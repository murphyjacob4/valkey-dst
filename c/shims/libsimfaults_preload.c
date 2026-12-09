/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE

#include "simfaults_ctl.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/futex.h>
#endif

#ifndef FUTEX_WAIT_PRIVATE
#define FUTEX_WAIT_PRIVATE 128
#endif

#ifndef FUTEX_WAKE_PRIVATE
#define FUTEX_WAKE_PRIVATE 129
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef O_TMPFILE
#define O_TMPFILE 0
#endif

#define SIMFAULTS_MAX_RULES 4096
#define SIMFAULTS_MAX_FDS 65536
#define SIMFAULTS_MAX_EPOLL_INSTANCES 64
#define SIMFAULTS_MAX_EXEMPT_IPS 8
#define SIMFAULTS_COND_TABLE_CAP 4096 /* Power of two for linear probing */
#define SIMFAULTS_LIVE_POLL_SLICE_NS (25LL * 1000000LL)
#define SIMFAULTS_LIVE_FAST_POLL_NS (1LL * 1000000LL)
#define SIMFAULTS_FD_SUMMARY_INTERVAL_NS (250LL * 1000000LL)
#define SIMFAULTS_NS_PER_US 1000LL
#define SIMFAULTS_NS_PER_MS 1000000LL
#define SIMFAULTS_NS_PER_SEC 1000000000LL

typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);
typedef int (*gettimeofday_fn)(struct timeval *, void *);
typedef time_t (*time_fn)(time_t *);
typedef int (*timespec_get_fn)(struct timespec *, int);
typedef long (*syscall_fn)(long, ...);
typedef int (*epoll_create_fn)(int);
typedef int (*epoll_create1_fn)(int);
typedef int (*epoll_ctl_fn)(int, int, int, struct epoll_event *);
typedef int (*epoll_wait_fn)(int, struct epoll_event *, int, int);
typedef int (*epoll_pwait_fn)(int, struct epoll_event *, int, int, const sigset_t *);
typedef int (*poll_fn)(struct pollfd *, nfds_t, int);
typedef int (*ppoll_fn)(struct pollfd *, nfds_t, const struct timespec *, const sigset_t *);
typedef int (*select_fn)(int, fd_set *, fd_set *, fd_set *, struct timeval *);
typedef int (*pselect_fn)(int, fd_set *, fd_set *, fd_set *, const struct timespec *, const sigset_t *);
typedef int (*nanosleep_fn)(const struct timespec *, struct timespec *);
typedef int (*clock_nanosleep_fn)(clockid_t, int, const struct timespec *, struct timespec *);
typedef int (*usleep_fn)(useconds_t);
typedef int (*pthread_cond_init_fn)(pthread_cond_t *, const pthread_condattr_t *);
typedef int (*pthread_cond_destroy_fn)(pthread_cond_t *);
typedef int (*pthread_cond_timedwait_fn)(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);
typedef int (*socket_fn)(int, int, int);
typedef int (*socketpair_fn)(int, int, int, int[2]);
typedef int (*pipe_fn)(int[2]);
typedef int (*pipe2_fn)(int[2], int);
typedef int (*eventfd_fn)(unsigned int, int);
typedef int (*open_fn)(const char *, int, ...);
typedef int (*openat_fn)(int, const char *, int, ...);
typedef int (*creat_fn)(const char *, mode_t);
typedef int (*dup_fn)(int);
typedef int (*dup2_fn)(int, int);
typedef int (*dup3_fn)(int, int, int);
typedef int (*fcntl_fn)(int, int, ...);
typedef int (*close_fn)(int);
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*bind_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*listen_fn)(int, int);
typedef int (*accept_fn)(int, struct sockaddr *, socklen_t *);
typedef int (*accept4_fn)(int, struct sockaddr *, socklen_t *, int);
typedef int (*getpeername_fn)(int, struct sockaddr *, socklen_t *);
typedef int (*getsockname_fn)(int, struct sockaddr *, socklen_t *);
typedef int (*getsockopt_fn)(int, int, int, void *, socklen_t *);
typedef ssize_t (*read_fn)(int, void *, size_t);
typedef ssize_t (*pread_fn)(int, void *, size_t, off_t);
typedef ssize_t (*readv_fn)(int, const struct iovec *, int);
typedef ssize_t (*recv_fn)(int, void *, size_t, int);
typedef ssize_t (*recvfrom_fn)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
typedef ssize_t (*recvmsg_fn)(int, struct msghdr *, int);
typedef ssize_t (*write_fn)(int, const void *, size_t);
typedef ssize_t (*writev_fn)(int, const struct iovec *, int);
typedef ssize_t (*send_fn)(int, const void *, size_t, int);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);

struct simfaultsSyms {
    clock_gettime_fn clock_gettime_f;
    gettimeofday_fn gettimeofday_f;
    time_fn time_f;
    timespec_get_fn timespec_get_f;
    syscall_fn syscall_f;
    epoll_create_fn epoll_create_f;
    epoll_create1_fn epoll_create1_f;
    epoll_ctl_fn epoll_ctl_f;
    epoll_wait_fn epoll_wait_f;
    epoll_pwait_fn epoll_pwait_f;
    poll_fn poll_f;
    ppoll_fn ppoll_f;
    select_fn select_f;
    pselect_fn pselect_f;
    nanosleep_fn nanosleep_f;
    clock_nanosleep_fn clock_nanosleep_f;
    usleep_fn usleep_f;
    pthread_cond_init_fn pthread_cond_init_f;
    pthread_cond_destroy_fn pthread_cond_destroy_f;
    pthread_cond_timedwait_fn pthread_cond_timedwait_f;
    socket_fn socket_f;
    socketpair_fn socketpair_f;
    pipe_fn pipe_f;
    pipe2_fn pipe2_f;
    eventfd_fn eventfd_f;
    open_fn open_f;
    open_fn open64_f;
    openat_fn openat_f;
    openat_fn openat64_f;
    creat_fn creat_f;
    creat_fn creat64_f;
    dup_fn dup_f;
    dup2_fn dup2_f;
    dup3_fn dup3_f;
    fcntl_fn fcntl_f;
    fcntl_fn fcntl64_f;
    close_fn close_f;
    connect_fn connect_f;
    bind_fn bind_f;
    listen_fn listen_f;
    accept_fn accept_f;
    accept4_fn accept4_f;
    getpeername_fn getpeername_f;
    getsockname_fn getsockname_f;
    getsockopt_fn getsockopt_f;
    read_fn read_f;
    pread_fn pread_f;
    readv_fn readv_f;
    recv_fn recv_f;
    recvfrom_fn recvfrom_f;
    recvmsg_fn recvmsg_f;
    write_fn write_f;
    writev_fn writev_f;
    send_fn send_f;
    sendto_fn sendto_f;
    sendmsg_fn sendmsg_f;
};

struct simfaultsRuleEntry {
    SimfaultsRule rule;
    bool applied;
    bool logged_start;
    bool logged_end;
    bool already_logged;
    /* Resolved endpoints for SIMFAULTS_RULE_PARTITION / SIMFAULTS_RULE_HEAL. */
    uint32_t src_ip_net;
    bool src_wild;
    uint32_t dst_ip_net;
    bool dst_wild;
    /* Per-rule, per-direction deterministic syscall hit counters for
     * SIMFAULTS_RULE_SOCK_IO_FAULT. Keeping inbound and outbound counters
     * separate prevents interleaved read/write loops (e.g. TLS want-write
     * retries probing read before retrying write) from phase-locking one
     * direction onto every `every_n`-th hit and failing 100% of calls. */
    uint64_t sock_io_read_hits;
    uint64_t sock_io_write_hits;
};

struct simfaultsFdInfo {
    bool is_inet_sock;
    bool is_tcp_sock;
    bool is_listener;
    bool is_accepted_tcp;
    bool is_connect_tcp;
    bool nonblocking;
    bool has_peer;
    bool has_local;
    bool connect_blackholed;
    uint16_t epoll_refcount;
    uint32_t peer_ipv4_net;
    uint16_t peer_port;
    uint32_t local_ipv4_net;
    uint16_t local_port;
    struct sockaddr_storage saved_peer_addr;
    socklen_t saved_peer_len;
};

struct simfaultsEpollWatch {
    int fd;
    uint32_t user_events;
    uint32_t kernel_events;
    epoll_data_t user_data;
};

struct simfaultsEpollInstance {
    bool active;
    int epfd;
    struct simfaultsEpollWatch *watches;
    size_t count;
    size_t cap;
};

struct simfaultsBlockState {
    bool block_in;
    SimfaultsPartitionMode in_mode;
    bool block_out;
    SimfaultsPartitionMode out_mode;
};

struct simfaultsCondSlot {
    uintptr_t key;
    clockid_t clock;
    bool occupied;
};

/* Fair FIFO futex-backed ticket lock eliminating glibc pthread_mutex barge-in lock
 * convoys when spinning IO threads contend with Valkey's main thread. */
struct simfaultsFairLock {
    _Atomic uint32_t next_ticket;
    _Atomic uint32_t now_serving;
};

_Static_assert(sizeof(_Atomic uint32_t) == sizeof(uint32_t), "futex word must be 32-bit");

#define SIMFAULTS_SNAP_IN_PAUSE (1u << 0)
#define SIMFAULTS_SNAP_MONO_FROZEN (1u << 1)
#define SIMFAULTS_SNAP_FIXED_RT (1u << 2)
#define SIMFAULTS_SNAP_HAS_PARTITION (1u << 3)
#define SIMFAULTS_SNAP_HAS_SOCK_IO_FAULT (1u << 4)

/* Atomic C11 seqlock snapshot of piecewise-linear clock & pause state between rule
 * breakpoints so clock_gettime/gettimeofday/time/timespec_get run lock-free even
 * while CLOCK_SET/CLOCK_STEP/CLOCK_SKEW rules are active. */
struct simfaultsClockSnap {
    _Atomic uint64_t seq;
    _Atomic int64_t cursor_sim_ns;
    _Atomic int64_t v_rt_ns;
    _Atomic int64_t v_mono_ns;
    _Atomic int64_t rt_skew_rem;
    _Atomic int64_t mono_skew_rem;
    _Atomic int64_t rt_ppm;
    _Atomic int64_t mono_ppm;
    _Atomic int64_t next_rule_sim_ns;
    _Atomic int64_t next_live_poll_sim_ns;
    _Atomic uint32_t flags;
};

struct simfaultsClockSnapPlain {
    int64_t cursor_sim_ns;
    int64_t v_rt_ns;
    int64_t v_mono_ns;
    int64_t rt_skew_rem;
    int64_t mono_skew_rem;
    int64_t rt_ppm;
    int64_t mono_ppm;
    int64_t next_rule_sim_ns;
    int64_t next_live_poll_sim_ns;
    uint32_t flags;
};

enum simfaultsClockQuery {
    SIMFAULTS_QUERY_PAUSE_ONLY = 0,
    SIMFAULTS_QUERY_REALTIME = 1,
    SIMFAULTS_QUERY_MONOTONIC = 2,
    SIMFAULTS_QUERY_BOOTTIME = 3,
};

static struct simfaultsState {
    struct simfaultsSyms syms;
    /* Strict lock order: lock -> fd_lock -> cond_lock. */
    struct simfaultsFairLock lock;
    pthread_mutex_t fd_lock;
    pthread_mutex_t cond_lock;

    char node_id[SIMFAULTS_MAX_NODE_NAME];
    char node_id_json[SIMFAULTS_MAX_NODE_NAME * 2];
    SimfaultsNodeMap node_map;
    uint32_t self_ipv4_net;
    bool has_self_ipv4;
    uint32_t exempt_ips[SIMFAULTS_MAX_EXEMPT_IPS];
    size_t exempt_ip_count;
    uint32_t simdisk_addr_ip_net;
    uint16_t simdisk_addr_port;
    bool has_simdisk_addr;
    uint32_t simdisk_host_ips[SIMFAULTS_MAX_EXEMPT_IPS];
    size_t simdisk_host_ip_count;

    int64_t origin_ns;
    int64_t init_mono_ns;
    int64_t init_boottime_offset_ns;

    bool fixed_rt_enabled;
    int64_t fixed_rt_ns;
    bool planted_replica_truncate_psync;

    /* Piecewise-linear clock integration state (protected by lock). */
    int64_t cursor_sim_ns;
    int64_t v_rt_ns;
    int64_t v_mono_ns;
    int64_t rt_skew_rem;
    int64_t mono_skew_rem;

    /* Fault rules (protected by lock). */
    struct simfaultsRuleEntry rules[SIMFAULTS_MAX_RULES];
    size_t rule_count;

    /* Live control file tail state (protected by lock). */
    bool live_enabled;
    char live_path[PATH_MAX];
    int live_fd;
    off_t live_offset;
    int64_t last_live_poll_sim_ns;
    char live_partial[512];
    size_t live_partial_len;

    /* Active merged pause episode tracking (protected by lock). */
    bool in_pause_episode;
    int64_t pause_ep_start_ns;
    int64_t pause_ep_end_ns;
    int64_t pause_ep_enter_sim_ns;
    bool pause_ep_freeze_mono;
    int pause_active_threads;

    /* Trace file (unbuffered O_APPEND writes). */
    int trace_fd;
    bool is_fork_child;

    /* Per-FD socket table & epoll interest registry (protected by fd_lock). */
    struct simfaultsFdInfo fds[SIMFAULTS_MAX_FDS];
    struct simfaultsEpollInstance epolls[SIMFAULTS_MAX_EPOLL_INSTANCES];
    uint32_t open_accepted_tcp_fds;
    uint32_t open_connect_tcp_fds;
    uint32_t epoll_registered_fds;
    uint64_t total_accepts;
    uint64_t total_closes;
    uint64_t close_while_in_epoll_count;

    /* Open-addressed table mapping pthread_cond_t* -> clockid_t (protected by cond_lock). */
    struct simfaultsCondSlot cond_table[SIMFAULTS_COND_TABLE_CAP];
    size_t cond_count;
} simfaults = {
    .lock = {0, 0},
    .fd_lock = PTHREAD_MUTEX_INITIALIZER,
    .cond_lock = PTHREAD_MUTEX_INITIALIZER,
    .live_fd = -1,
    .last_live_poll_sim_ns = INT64_MIN,
    .trace_fd = -1,
    .is_fork_child = false,
};

/* Lock-free fast-path atomics avoiding mutex overhead on non-INET FDs, clock queries, and fault-free runs. */
static _Atomic uint8_t g_fd_is_inet[SIMFAULTS_MAX_FDS];
static _Atomic uint8_t g_fd_is_epoll[SIMFAULTS_MAX_FDS];
static _Atomic uint8_t g_fd_in_epoll[SIMFAULTS_MAX_FDS];
static _Atomic uint8_t g_fd_is_tcp_io[SIMFAULTS_MAX_FDS];
static _Atomic uint32_t g_partition_rule_count = 0;
static _Atomic uint32_t g_clock_or_pause_rule_count = 0;
static _Atomic uint32_t g_sock_io_fault_rule_count = 0;
static _Atomic uint32_t g_live_poll_busy = 0;
static _Atomic int64_t g_next_fd_summary_sim_ns = INT64_MAX;
static struct simfaultsClockSnap g_clock_snap;

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static __thread int tls_in_shim = 0;
static __thread int tls_state_lock_cancel_state = PTHREAD_CANCEL_ENABLE;

/* --------------------------------------------------------------------------
 * Low-level helpers & fatal diagnostics
 * -------------------------------------------------------------------------- */

static inline int simfaults_cancel_disable(void) {
    int old_state = PTHREAD_CANCEL_ENABLE;
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_state);
    return old_state;
}

static inline void simfaults_cancel_restore(int old_state) {
    (void)pthread_setcancelstate(old_state, NULL);
}

static void write_all_fd(int fd, const char *buf, size_t len) {
    if (fd < 0 || !buf || len == 0) return;
    int old_cancel = simfaults_cancel_disable();
    size_t off = 0;
    while (off < len) {
        ssize_t n = simfaults.syms.write_f ? simfaults.syms.write_f(fd, buf + off, len - off)
                                           : (ssize_t)syscall(SYS_write, fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
    simfaults_cancel_restore(old_cancel);
}

static int raw_open_ro(const char *path) {
    if (simfaults.syms.open_f) return simfaults.syms.open_f(path, O_RDONLY | O_CLOEXEC);
    return (int)syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
}

static int raw_open_append(const char *path) {
    if (simfaults.syms.open_f) return simfaults.syms.open_f(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    return (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
}

static ssize_t raw_read_fd(int fd, void *buf, size_t len) {
    if (simfaults.syms.read_f) return simfaults.syms.read_f(fd, buf, len);
    return (ssize_t)syscall(SYS_read, fd, buf, len);
}

static ssize_t raw_pread_fd(int fd, void *buf, size_t len, off_t off) {
    if (simfaults.syms.pread_f) return simfaults.syms.pread_f(fd, buf, len, off);
    return (ssize_t)syscall(SYS_pread64, fd, buf, len, off);
}

static int raw_close_fd(int fd) {
    if (simfaults.syms.close_f) return simfaults.syms.close_f(fd);
    return (int)syscall(SYS_close, fd);
}

static inline void raw_futex_wait(_Atomic uint32_t *uaddr, uint32_t expected) {
    if (simfaults.syms.syscall_f) {
        (void)simfaults.syms.syscall_f(SYS_futex, (void *)uaddr, (long)FUTEX_WAIT_PRIVATE, (long)expected, NULL, NULL, 0L);
    } else {
        (void)syscall(SYS_futex, (void *)uaddr, (long)FUTEX_WAIT_PRIVATE, (long)expected, NULL, NULL, 0L);
    }
}

static inline void raw_futex_wake_all(_Atomic uint32_t *uaddr) {
    if (simfaults.syms.syscall_f) {
        (void)simfaults.syms.syscall_f(SYS_futex, (void *)uaddr, (long)FUTEX_WAKE_PRIVATE, (long)INT_MAX, NULL, NULL, 0L);
    } else {
        (void)syscall(SYS_futex, (void *)uaddr, (long)FUTEX_WAKE_PRIVATE, (long)INT_MAX, NULL, NULL, 0L);
    }
}

/* Disable thread cancellation while holding simfaults.lock so pthread_cancel()
 * (e.g. Valkey dynamic CONFIG SET io-threads shrinking workers) can never unwind
 * out of internal live-file/trace I/O and permanently wedge the ticket lock. */
static void simfaults_state_lock(void) {
    int old_cancel = simfaults_cancel_disable();
    uint32_t my_ticket = atomic_fetch_add_explicit(&simfaults.lock.next_ticket, 1u, memory_order_seq_cst);
    uint32_t cur = atomic_load_explicit(&simfaults.lock.now_serving, memory_order_seq_cst);
    if (cur == my_ticket) {
        tls_state_lock_cancel_state = old_cancel;
        return;
    }

    int saved_errno = errno;
    while (cur != my_ticket) {
        raw_futex_wait(&simfaults.lock.now_serving, cur);
        cur = atomic_load_explicit(&simfaults.lock.now_serving, memory_order_seq_cst);
    }
    errno = saved_errno;
    tls_state_lock_cancel_state = old_cancel;
}

static void simfaults_state_unlock(void) {
    int old_cancel = tls_state_lock_cancel_state;
    tls_state_lock_cancel_state = PTHREAD_CANCEL_ENABLE;
    uint32_t next = atomic_fetch_add_explicit(&simfaults.lock.now_serving, 1u, memory_order_seq_cst) + 1u;
    uint32_t tail = atomic_load_explicit(&simfaults.lock.next_ticket, memory_order_seq_cst);
    if (tail != next) {
        int saved_errno = errno;
        raw_futex_wake_all(&simfaults.lock.now_serving);
        errno = saved_errno;
    }
    simfaults_cancel_restore(old_cancel);
}

/* Fork child inherits only the calling thread (which owned simfaults.lock across fork);
 * discard any ghost parent waiters so the child never stalls on parent ticket numbers. */
static void simfaults_state_lock_reset_child(void) {
    int old_cancel = tls_state_lock_cancel_state;
    tls_state_lock_cancel_state = PTHREAD_CANCEL_ENABLE;
    atomic_store_explicit(&simfaults.lock.next_ticket, 0u, memory_order_relaxed);
    atomic_store_explicit(&simfaults.lock.now_serving, 0u, memory_order_release);
    simfaults_cancel_restore(old_cancel);
}

static void simfaults_fatal(const char *msg) {
    if (msg) {
        write_all_fd(STDERR_FILENO, "libsimfaults_preload fatal: ", 28);
        write_all_fd(STDERR_FILENO, msg, strlen(msg));
        write_all_fd(STDERR_FILENO, "\n", 1);
    }
    _exit(2);
}

static void json_escape_string(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    size_t out = 0;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    for (const unsigned char *p = (const unsigned char *)src; *p != '\0'; p++) {
        if (*p == '"' || *p == '\\') {
            if (out + 2 >= cap) break;
            dst[out++] = '\\';
            dst[out++] = (char)*p;
        } else if (*p < 0x20) {
            if (out + 6 >= cap) break;
            int n = snprintf(dst + out, cap - out, "\\u%04x", (unsigned)*p);
            if (n <= 0) break;
            out += (size_t)n;
        } else {
            if (out + 1 >= cap) break;
            dst[out++] = (char)*p;
        }
    }
    dst[out] = '\0';
}

static inline bool ptr_is_null(const void *p) {
    const void *volatile vp = p;
    return vp == NULL;
}

static inline int64_t ts_to_ns(const struct timespec *ts) {
    return (int64_t)ts->tv_sec * SIMFAULTS_NS_PER_SEC + (int64_t)ts->tv_nsec;
}

static inline struct timespec ns_to_ts(int64_t ns) {
    struct timespec ts;
    int64_t sec = ns / SIMFAULTS_NS_PER_SEC;
    int64_t rem = ns % SIMFAULTS_NS_PER_SEC;
    if (rem < 0) {
        rem += SIMFAULTS_NS_PER_SEC;
        sec -= 1;
    }
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)rem;
    return ts;
}

static inline struct timeval ns_to_tv(int64_t ns) {
    struct timespec ts = ns_to_ts(ns);
    struct timeval tv;
    tv.tv_sec = ts.tv_sec;
    tv.tv_usec = ts.tv_nsec / SIMFAULTS_NS_PER_US;
    return tv;
}

static inline uint64_t sim_ns_to_t_us(int64_t sim_ns) {
    return (sim_ns > 0) ? (uint64_t)(sim_ns / SIMFAULTS_NS_PER_US) : 0u;
}

static inline int64_t raw_clock_ns(clockid_t clk_id) {
    struct timespec ts = {0, 0};
    if (simfaults.syms.clock_gettime_f(clk_id, &ts) != 0) return 0;
    return ts_to_ns(&ts);
}

static inline bool is_realtime_clock(clockid_t clk_id) {
    if (clk_id == CLOCK_REALTIME) return true;
#ifdef CLOCK_REALTIME_COARSE
    if (clk_id == CLOCK_REALTIME_COARSE) return true;
#endif
#ifdef CLOCK_REALTIME_ALARM
    if (clk_id == CLOCK_REALTIME_ALARM) return true;
#endif
    return false;
}

static inline bool is_boottime_clock(clockid_t clk_id) {
#ifdef CLOCK_BOOTTIME
    if (clk_id == CLOCK_BOOTTIME) return true;
#endif
#ifdef CLOCK_BOOTTIME_ALARM
    if (clk_id == CLOCK_BOOTTIME_ALARM) return true;
#endif
    return false;
}

static inline bool is_monotonic_clock(clockid_t clk_id) {
    if (clk_id == CLOCK_MONOTONIC) return true;
#ifdef CLOCK_MONOTONIC_RAW
    if (clk_id == CLOCK_MONOTONIC_RAW) return true;
#endif
#ifdef CLOCK_MONOTONIC_COARSE
    if (clk_id == CLOCK_MONOTONIC_COARSE) return true;
#endif
    return is_boottime_clock(clk_id);
}

static void *resolve_cond_sym(const char *name) {
#if defined(__GLIBC__)
    void *p = dlvsym(RTLD_NEXT, name, "GLIBC_2.3.2");
    if (p) return p;
    p = dlvsym(RTLD_NEXT, name, "GLIBC_2.17");
    if (p) return p;
#endif
    return dlsym(RTLD_NEXT, name);
}

/* --------------------------------------------------------------------------
 * Trace emission (simfaults_trace.jsonl)
 * -------------------------------------------------------------------------- */

static void trace_emit_clock_set(int64_t sim_ns, int64_t wall_ms) {
    if (simfaults.trace_fd < 0) return;
    char buf[512];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"clock_set\","
                     "\"clock\":\"realtime\",\"wall_ms\":%" PRId64 "}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     wall_ms);
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void trace_emit_clock_step(int64_t sim_ns, SimfaultsClockTarget target, int64_t delta_us) {
    if (simfaults.trace_fd < 0) return;
    char buf[512];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"clock_step\","
                     "\"clock\":\"%s\",\"delta_us\":%" PRId64 "}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     simfaults_clock_target_str(target),
                     delta_us);
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void trace_emit_clock_skew(int64_t sim_ns, SimfaultsClockTarget target, int32_t ppm, uint64_t start_ms, uint64_t end_ms) {
    if (simfaults.trace_fd < 0) return;
    char buf[512];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"clock_skew\","
                     "\"clock\":\"%s\",\"ppm\":%" PRId32 ",\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64 "}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     simfaults_clock_target_str(target),
                     ppm,
                     start_ms,
                     end_ms);
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void trace_emit_pause_enter(int64_t sim_ns, int64_t start_ns, int64_t end_ns, bool freeze_mono) {
    if (simfaults.trace_fd < 0) return;
    uint64_t start_ms = (start_ns > 0) ? (uint64_t)(start_ns / SIMFAULTS_NS_PER_MS) : 0u;
    uint64_t end_ms = (end_ns > 0) ? (uint64_t)(end_ns / SIMFAULTS_NS_PER_MS) : 0u;
    char buf[512];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"pause_enter\","
                     "\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64 ",\"freeze_monotonic\":%s}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     start_ms,
                     end_ms,
                     freeze_mono ? "true" : "false");
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void trace_emit_pause_exit(int64_t sim_ns, int64_t start_ns, int64_t end_ns, bool freeze_mono, uint64_t duration_us) {
    if (simfaults.trace_fd < 0) return;
    uint64_t start_ms = (start_ns > 0) ? (uint64_t)(start_ns / SIMFAULTS_NS_PER_MS) : 0u;
    uint64_t end_ms = (end_ns > 0) ? (uint64_t)(end_ns / SIMFAULTS_NS_PER_MS) : 0u;
    char buf[512];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"pause_exit\","
                     "\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64 ",\"freeze_monotonic\":%s,"
                     "\"duration_us\":%" PRIu64 "}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     start_ms,
                     end_ms,
                     freeze_mono ? "true" : "false",
                     duration_us);
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static uint16_t partition_trace_port(const SimfaultsRule *r) {
    if (r->u.partition.dst.port != 0) return r->u.partition.dst.port;
    return r->u.partition.src.port;
}

static void trace_emit_partition_apply(int64_t sim_ns, const SimfaultsRule *r) {
    if (simfaults.trace_fd < 0 || !r || r->kind != SIMFAULTS_RULE_PARTITION) return;
    char src_j[SIMFAULTS_MAX_NODE_NAME * 2];
    char dst_j[SIMFAULTS_MAX_NODE_NAME * 2];
    json_escape_string(r->u.partition.src.node, src_j, sizeof(src_j));
    json_escape_string(r->u.partition.dst.node, dst_j, sizeof(dst_j));
    uint16_t port = partition_trace_port(r);
    char buf[768];
    int n = 0;
    if (port != 0) {
        n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"partition_apply\","
                     "\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64
                     ",\"src\":\"%s\",\"dst\":\"%s\",\"port\":%" PRIu16 ",\"mode\":\"%s\",\"direction\":\"%s\"}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     r->u.partition.start_ms,
                     r->u.partition.end_ms,
                     src_j,
                     dst_j,
                     port,
                     simfaults_partition_mode_str(r->u.partition.mode),
                     simfaults_partition_dir_str(r->u.partition.direction));
    } else {
        n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"partition_apply\","
                     "\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64
                     ",\"src\":\"%s\",\"dst\":\"%s\",\"mode\":\"%s\",\"direction\":\"%s\"}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     r->u.partition.start_ms,
                     r->u.partition.end_ms,
                     src_j,
                     dst_j,
                     simfaults_partition_mode_str(r->u.partition.mode),
                     simfaults_partition_dir_str(r->u.partition.direction));
    }
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void trace_emit_partition_heal(int64_t sim_ns, const SimfaultsRule *r) {
    if (simfaults.trace_fd < 0 || !r || r->kind != SIMFAULTS_RULE_PARTITION) return;
    char src_j[SIMFAULTS_MAX_NODE_NAME * 2];
    char dst_j[SIMFAULTS_MAX_NODE_NAME * 2];
    json_escape_string(r->u.partition.src.node, src_j, sizeof(src_j));
    json_escape_string(r->u.partition.dst.node, dst_j, sizeof(dst_j));
    uint16_t port = partition_trace_port(r);
    char buf[768];
    int n = 0;
    if (port != 0) {
        n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"partition_heal\","
                     "\"src\":\"%s\",\"dst\":\"%s\",\"port\":%" PRIu16 ",\"mode\":\"%s\",\"direction\":\"%s\"}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     src_j,
                     dst_j,
                     port,
                     simfaults_partition_mode_str(r->u.partition.mode),
                     simfaults_partition_dir_str(r->u.partition.direction));
    } else {
        n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"partition_heal\","
                     "\"src\":\"%s\",\"dst\":\"%s\",\"mode\":\"%s\",\"direction\":\"%s\"}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     src_j,
                     dst_j,
                     simfaults_partition_mode_str(r->u.partition.mode),
                     simfaults_partition_dir_str(r->u.partition.direction));
    }
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void trace_emit_fd_close_while_in_epoll(int64_t sim_ns, int fd) {
    if (simfaults.trace_fd < 0 || simfaults.is_fork_child) return;
    char buf[256];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"fd_close_while_in_epoll\","
                     "\"fd\":%d}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     fd);
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void emit_fd_epoll_summary_now(int64_t sim_ns) {
    if (simfaults.trace_fd < 0 || simfaults.is_fork_child) return;

    pthread_mutex_lock(&simfaults.fd_lock);
    uint32_t open_acc = simfaults.open_accepted_tcp_fds;
    uint32_t open_conn = simfaults.open_connect_tcp_fds;
    uint32_t epoll_reg = simfaults.epoll_registered_fds;
    uint64_t tot_acc = simfaults.total_accepts;
    uint64_t tot_cls = simfaults.total_closes;
    uint64_t close_in_ep = simfaults.close_while_in_epoll_count;
    pthread_mutex_unlock(&simfaults.fd_lock);

    char buf[512];
    int n = snprintf(buf,
                     sizeof(buf),
                     "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"event\":\"fd_epoll_summary\","
                     "\"open_accepted_tcp_fds\":%" PRIu32 ",\"open_connect_tcp_fds\":%" PRIu32
                     ",\"epoll_registered_fds\":%" PRIu32 ",\"total_accepts\":%" PRIu64
                     ",\"total_closes\":%" PRIu64 ",\"close_while_in_epoll_count\":%" PRIu64 "}\n",
                     sim_ns_to_t_us(sim_ns),
                     simfaults.node_id_json,
                     open_acc,
                     open_conn,
                     epoll_reg,
                     tot_acc,
                     tot_cls,
                     close_in_ep);
    if (n > 0 && (size_t)n < sizeof(buf)) write_all_fd(simfaults.trace_fd, buf, (size_t)n);
}

static void maybe_emit_fd_epoll_summary(int64_t now_sim) {
    if (simfaults.trace_fd < 0 || simfaults.is_fork_child) return;
    int64_t next_ns = atomic_load_explicit(&g_next_fd_summary_sim_ns, memory_order_relaxed);
    if (now_sim < next_ns) return;
    int64_t new_next = (now_sim > INT64_MAX - SIMFAULTS_FD_SUMMARY_INTERVAL_NS)
                           ? INT64_MAX
                           : (now_sim + SIMFAULTS_FD_SUMMARY_INTERVAL_NS);
    if (!atomic_compare_exchange_strong_explicit(
            &g_next_fd_summary_sim_ns, &next_ns, new_next, memory_order_acq_rel, memory_order_relaxed)) {
        return;
    }
    emit_fd_epoll_summary_now(now_sim);
}

/* --------------------------------------------------------------------------
 * Rule ingestion (SIMFAULTS_CFG and append-only SIMFAULTS_LIVE)
 * -------------------------------------------------------------------------- */

static void add_rule_locked(const SimfaultsRule *rule) {
    if (simfaults.rule_count >= SIMFAULTS_MAX_RULES) {
        simfaults_fatal("rule table capacity exceeded");
    }
    struct simfaultsRuleEntry *e = &simfaults.rules[simfaults.rule_count];
    memset(e, 0, sizeof(*e));
    e->rule = *rule;

    if (rule->kind == SIMFAULTS_RULE_PARTITION) {
        if (simfaults_resolve_endpoint(&simfaults.node_map, rule->u.partition.src.node, &e->src_ip_net, &e->src_wild) != 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "unknown PARTITION src endpoint '%s' not in SIMFAULTS_NODE_MAP",
                     rule->u.partition.src.node);
            simfaults_fatal(msg);
        }
        if (simfaults_resolve_endpoint(&simfaults.node_map, rule->u.partition.dst.node, &e->dst_ip_net, &e->dst_wild) != 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "unknown PARTITION dst endpoint '%s' not in SIMFAULTS_NODE_MAP",
                     rule->u.partition.dst.node);
            simfaults_fatal(msg);
        }
        atomic_fetch_add_explicit(&g_partition_rule_count, 1u, memory_order_release);
    } else if (rule->kind == SIMFAULTS_RULE_HEAL) {
        if (simfaults_resolve_endpoint(&simfaults.node_map, rule->u.heal.src.node, &e->src_ip_net, &e->src_wild) != 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "unknown HEAL src endpoint '%s' not in SIMFAULTS_NODE_MAP",
                     rule->u.heal.src.node);
            simfaults_fatal(msg);
        }
        if (simfaults_resolve_endpoint(&simfaults.node_map, rule->u.heal.dst.node, &e->dst_ip_net, &e->dst_wild) != 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "unknown HEAL dst endpoint '%s' not in SIMFAULTS_NODE_MAP",
                     rule->u.heal.dst.node);
            simfaults_fatal(msg);
        }
    } else if (rule->kind == SIMFAULTS_RULE_CLOCK_SET || rule->kind == SIMFAULTS_RULE_CLOCK_STEP ||
               rule->kind == SIMFAULTS_RULE_CLOCK_SKEW || rule->kind == SIMFAULTS_RULE_PAUSE) {
        atomic_fetch_add_explicit(&g_clock_or_pause_rule_count, 1u, memory_order_release);
    } else if (rule->kind == SIMFAULTS_RULE_SOCK_IO_FAULT) {
        atomic_fetch_add_explicit(&g_sock_io_fault_rule_count, 1u, memory_order_release);
    }

    simfaults.rule_count++;
}

static void load_cfg_file_locked(const char *path) {
    int fd = raw_open_ro(path);
    if (fd < 0) {
        char msg[PATH_MAX + 64];
        snprintf(msg, sizeof(msg), "cannot open SIMFAULTS_CFG '%s'", path);
        simfaults_fatal(msg);
    }

    char buf[4096];
    char line[512];
    size_t line_len = 0;

    for (;;) {
        ssize_t n = raw_read_fd(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            (void)raw_close_fd(fd);
            simfaults_fatal("read error on SIMFAULTS_CFG");
        }
        if (n == 0) break;
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                SimfaultsRule rule;
                int rc = simfaults_parse_rule_line(line, &rule);
                if (rc < 0) {
                    (void)raw_close_fd(fd);
                    simfaults_fatal("invalid rule in SIMFAULTS_CFG");
                }
                if (rc == 1) add_rule_locked(&rule);
                line_len = 0;
            } else {
                if (line_len + 1 >= sizeof(line)) {
                    (void)raw_close_fd(fd);
                    simfaults_fatal("overlong line in SIMFAULTS_CFG");
                }
                line[line_len++] = c;
            }
        }
    }

    if (line_len > 0) {
        line[line_len] = '\0';
        SimfaultsRule rule;
        int rc = simfaults_parse_rule_line(line, &rule);
        if (rc < 0) {
            (void)raw_close_fd(fd);
            simfaults_fatal("invalid trailing rule in SIMFAULTS_CFG");
        }
        if (rc == 1) add_rule_locked(&rule);
    }
    (void)raw_close_fd(fd);
}

static void reload_live_locked(int64_t now_sim, bool force) {
    if (!simfaults.live_enabled) return;
    if (!force && simfaults.last_live_poll_sim_ns != INT64_MIN) {
        if (now_sim < simfaults.last_live_poll_sim_ns ||
            (now_sim - simfaults.last_live_poll_sim_ns) < SIMFAULTS_LIVE_FAST_POLL_NS) {
            return;
        }
    }
    if (simfaults.last_live_poll_sim_ns == INT64_MIN || now_sim > simfaults.last_live_poll_sim_ns) {
        simfaults.last_live_poll_sim_ns = now_sim;
    }

    if (simfaults.live_fd < 0) {
        int fd = raw_open_ro(simfaults.live_path);
        if (fd < 0) return; /* File may be created lazily after startup. */
        simfaults.live_fd = fd;
    }

    char buf[2048];
    for (;;) {
        ssize_t n = raw_pread_fd(simfaults.live_fd, buf, sizeof(buf), simfaults.live_offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (n == 0) break;
        simfaults.live_offset += n;

        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n') {
                simfaults.live_partial[simfaults.live_partial_len] = '\0';
                SimfaultsRule rule;
                int rc = simfaults_parse_rule_line(simfaults.live_partial, &rule);
                if (rc == 1) {
                    add_rule_locked(&rule);
                } else if (rc < 0) {
                    simfaults_fatal("invalid rule in SIMFAULTS_LIVE");
                }
                simfaults.live_partial_len = 0;
            } else {
                if (simfaults.live_partial_len + 1 >= sizeof(simfaults.live_partial)) {
                    simfaults_fatal("overlong line in SIMFAULTS_LIVE");
                }
                simfaults.live_partial[simfaults.live_partial_len++] = c;
            }
        }
    }
}

/* --------------------------------------------------------------------------
 * Piecewise-linear clock integration engine
 * -------------------------------------------------------------------------- */

static int64_t active_skew_ppm_locked(int64_t at_sim_ns, SimfaultsClockTarget clk) {
    int64_t total_ppm = 0;
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const SimfaultsRule *r = &simfaults.rules[i].rule;
        if (r->kind != SIMFAULTS_RULE_CLOCK_SKEW) continue;
        if (r->u.clock_skew.clock != SIMFAULTS_CLOCK_BOTH && r->u.clock_skew.clock != clk) continue;
        int64_t s_ns = (int64_t)r->u.clock_skew.start_ms * SIMFAULTS_NS_PER_MS;
        int64_t e_ns = (int64_t)r->u.clock_skew.end_ms * SIMFAULTS_NS_PER_MS;
        if (s_ns <= at_sim_ns && at_sim_ns < e_ns) {
            total_ppm += (int64_t)r->u.clock_skew.ppm;
        }
    }
    if (total_ppm < -500000) total_ppm = -500000;
    return total_ppm;
}

static bool is_mono_frozen_locked(int64_t at_sim_ns) {
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const SimfaultsRule *r = &simfaults.rules[i].rule;
        if (r->kind != SIMFAULTS_RULE_PAUSE || !r->u.pause.freeze_monotonic) continue;
        int64_t s_ns = (int64_t)r->u.pause.start_ms * SIMFAULTS_NS_PER_MS;
        int64_t e_ns = (int64_t)r->u.pause.end_ms * SIMFAULTS_NS_PER_MS;
        if (s_ns <= at_sim_ns && at_sim_ns < e_ns) return true;
    }
    return false;
}

static bool heal_ep_matches(uint32_t h_ip, bool h_wild, uint16_t h_port, uint32_t p_ip, bool p_wild, uint16_t p_port) {
    bool ip_ok = h_wild || (!p_wild && h_ip == p_ip);
    bool port_ok = (h_port == 0) || (h_port == p_port);
    return ip_ok && port_ok;
}

static bool heal_matches_partition_locked(const struct simfaultsRuleEntry *h, const struct simfaultsRuleEntry *p) {
    if (h->rule.kind != SIMFAULTS_RULE_HEAL || p->rule.kind != SIMFAULTS_RULE_PARTITION) return false;
    if (h->rule.u.heal.at_ms < p->rule.u.partition.start_ms) return false;

    uint16_t hs_port = h->rule.u.heal.src.port;
    uint16_t hd_port = h->rule.u.heal.dst.port;
    uint16_t ps_port = p->rule.u.partition.src.port;
    uint16_t pd_port = p->rule.u.partition.dst.port;

    if (heal_ep_matches(h->src_ip_net, h->src_wild, hs_port, p->src_ip_net, p->src_wild, ps_port) &&
        heal_ep_matches(h->dst_ip_net, h->dst_wild, hd_port, p->dst_ip_net, p->dst_wild, pd_port)) {
        return true;
    }
    if (p->rule.u.partition.direction == SIMFAULTS_PART_SYMMETRIC &&
        heal_ep_matches(h->src_ip_net, h->src_wild, hs_port, p->dst_ip_net, p->dst_wild, pd_port) &&
        heal_ep_matches(h->dst_ip_net, h->dst_wild, hd_port, p->src_ip_net, p->src_wild, ps_port)) {
        return true;
    }
    return false;
}

static int64_t partition_effective_end_ns_locked(size_t p_idx) {
    const struct simfaultsRuleEntry *p = &simfaults.rules[p_idx];
    int64_t eff_end = (int64_t)p->rule.u.partition.end_ms * SIMFAULTS_NS_PER_MS;
    for (size_t j = 0; j < simfaults.rule_count; j++) {
        const struct simfaultsRuleEntry *h = &simfaults.rules[j];
        if (h->rule.kind != SIMFAULTS_RULE_HEAL) continue;
        if (!heal_matches_partition_locked(h, p)) continue;
        int64_t h_ns = (int64_t)h->rule.u.heal.at_ms * SIMFAULTS_NS_PER_MS;
        if (h_ns < eff_end) eff_end = h_ns;
    }
    return eff_end;
}

static int64_t find_next_partition_transition_after_locked(int64_t sim_ns) {
    if (atomic_load_explicit(&g_partition_rule_count, memory_order_acquire) == 0) return INT64_MAX;
    int64_t best = INT64_MAX;
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const struct simfaultsRuleEntry *e = &simfaults.rules[i];
        if (e->rule.kind != SIMFAULTS_RULE_PARTITION) continue;
        int64_t s_ns = (int64_t)e->rule.u.partition.start_ms * SIMFAULTS_NS_PER_MS;
        int64_t e_ns = partition_effective_end_ns_locked(i);
        if (s_ns > sim_ns && s_ns < best) best = s_ns;
        if (e_ns > sim_ns && e_ns < best) best = e_ns;
    }
    return best;
}

static void apply_due_events_at_cursor_locked(void) {
    int64_t cur = simfaults.cursor_sim_ns;
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        struct simfaultsRuleEntry *e = &simfaults.rules[i];
        if (e->rule.kind == SIMFAULTS_RULE_CLOCK_SET && !e->applied) {
            int64_t at_ns = (int64_t)e->rule.u.clock_set.at_ms * SIMFAULTS_NS_PER_MS;
            if (at_ns <= cur) {
                e->applied = true;
                simfaults.v_rt_ns = e->rule.u.clock_set.wall_ms * SIMFAULTS_NS_PER_MS;
                simfaults.rt_skew_rem = 0;
                if (!e->already_logged) trace_emit_clock_set(cur, e->rule.u.clock_set.wall_ms);
            }
        } else if (e->rule.kind == SIMFAULTS_RULE_CLOCK_STEP && !e->applied) {
            int64_t at_ns = (int64_t)e->rule.u.clock_step.at_ms * SIMFAULTS_NS_PER_MS;
            if (at_ns <= cur) {
                e->applied = true;
                int64_t delta_ns = e->rule.u.clock_step.delta_us * SIMFAULTS_NS_PER_US;
                SimfaultsClockTarget clk = e->rule.u.clock_step.clock;
                if (clk == SIMFAULTS_CLOCK_REALTIME || clk == SIMFAULTS_CLOCK_BOTH) {
                    simfaults.v_rt_ns += delta_ns;
                }
                if (clk == SIMFAULTS_CLOCK_MONOTONIC || clk == SIMFAULTS_CLOCK_BOTH) {
                    simfaults.v_mono_ns += delta_ns;
                    if (simfaults.v_mono_ns < 0) simfaults.v_mono_ns = 0;
                }
                if (!e->already_logged) trace_emit_clock_step(cur, clk, e->rule.u.clock_step.delta_us);
            }
        } else if (e->rule.kind == SIMFAULTS_RULE_CLOCK_SKEW && !e->logged_start) {
            int64_t s_ns = (int64_t)e->rule.u.clock_skew.start_ms * SIMFAULTS_NS_PER_MS;
            if (s_ns <= cur) {
                e->logged_start = true;
                if (!e->already_logged) {
                    trace_emit_clock_skew(cur,
                                          e->rule.u.clock_skew.clock,
                                          e->rule.u.clock_skew.ppm,
                                          e->rule.u.clock_skew.start_ms,
                                          e->rule.u.clock_skew.end_ms);
                }
            }
        } else if (e->rule.kind == SIMFAULTS_RULE_PARTITION) {
            int64_t s_ns = (int64_t)e->rule.u.partition.start_ms * SIMFAULTS_NS_PER_MS;
            int64_t eff_end = partition_effective_end_ns_locked(i);
            if (!e->logged_start && s_ns <= cur && s_ns < eff_end) {
                e->logged_start = true;
                if (!e->already_logged) {
                    trace_emit_partition_apply(cur, &e->rule);
                }
            }
            if (e->logged_start && !e->logged_end && eff_end <= cur) {
                e->logged_end = true;
                if (!e->already_logged) {
                    trace_emit_partition_heal(cur, &e->rule);
                }
            }
        }
    }
}

static int64_t find_next_clock_breakpoint_locked(int64_t after_ns, int64_t limit_ns) {
    int64_t best = limit_ns;
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const struct simfaultsRuleEntry *e = &simfaults.rules[i];
        switch (e->rule.kind) {
        case SIMFAULTS_RULE_CLOCK_SET:
            if (!e->applied) {
                int64_t t = (int64_t)e->rule.u.clock_set.at_ms * SIMFAULTS_NS_PER_MS;
                if (t > after_ns && t < best) best = t;
            }
            break;
        case SIMFAULTS_RULE_CLOCK_STEP:
            if (!e->applied) {
                int64_t t = (int64_t)e->rule.u.clock_step.at_ms * SIMFAULTS_NS_PER_MS;
                if (t > after_ns && t < best) best = t;
            }
            break;
        case SIMFAULTS_RULE_CLOCK_SKEW: {
            int64_t s = (int64_t)e->rule.u.clock_skew.start_ms * SIMFAULTS_NS_PER_MS;
            int64_t en = (int64_t)e->rule.u.clock_skew.end_ms * SIMFAULTS_NS_PER_MS;
            if (s > after_ns && s < best) best = s;
            if (en > after_ns && en < best) best = en;
            break;
        }
        case SIMFAULTS_RULE_PAUSE:
            if (e->rule.u.pause.freeze_monotonic) {
                int64_t s = (int64_t)e->rule.u.pause.start_ms * SIMFAULTS_NS_PER_MS;
                int64_t en = (int64_t)e->rule.u.pause.end_ms * SIMFAULTS_NS_PER_MS;
                if (s > after_ns && s < best) best = s;
                if (en > after_ns && en < best) best = en;
            }
            break;
        case SIMFAULTS_RULE_NONE:
        default: break;
        }
    }
    return best;
}

static void advance_clocks_locked(int64_t target_sim_ns) {
    if (target_sim_ns < simfaults.cursor_sim_ns) {
        target_sim_ns = simfaults.cursor_sim_ns;
    }
    if (simfaults.rule_count == 0) {
        int64_t dt = target_sim_ns - simfaults.cursor_sim_ns;
        simfaults.v_rt_ns += dt;
        simfaults.v_mono_ns += dt;
        simfaults.cursor_sim_ns = target_sim_ns;
        return;
    }

    for (;;) {
        apply_due_events_at_cursor_locked();
        if (simfaults.cursor_sim_ns >= target_sim_ns) break;

        int64_t next_t = find_next_clock_breakpoint_locked(simfaults.cursor_sim_ns, target_sim_ns);
        int64_t dt = next_t - simfaults.cursor_sim_ns;

        int64_t rt_ppm = active_skew_ppm_locked(simfaults.cursor_sim_ns, SIMFAULTS_CLOCK_REALTIME);
        if (rt_ppm == 0) {
            simfaults.v_rt_ns += dt;
        } else {
            __int128 num = (__int128)dt * (__int128)rt_ppm + (__int128)simfaults.rt_skew_rem;
            int64_t extra = (int64_t)(num / 1000000);
            simfaults.rt_skew_rem = (int64_t)(num % 1000000);
            simfaults.v_rt_ns += dt + extra;
        }

        if (!is_mono_frozen_locked(simfaults.cursor_sim_ns)) {
            int64_t mono_ppm = active_skew_ppm_locked(simfaults.cursor_sim_ns, SIMFAULTS_CLOCK_MONOTONIC);
            if (mono_ppm == 0) {
                simfaults.v_mono_ns += dt;
            } else {
                __int128 num = (__int128)dt * (__int128)mono_ppm + (__int128)simfaults.mono_skew_rem;
                int64_t extra = (int64_t)(num / 1000000);
                simfaults.mono_skew_rem = (int64_t)(num % 1000000);
                simfaults.v_mono_ns += dt + extra;
                if (simfaults.v_mono_ns < 0) simfaults.v_mono_ns = 0;
            }
        }

        simfaults.cursor_sim_ns = next_t;
    }
}

/* --------------------------------------------------------------------------
 * Cooperative overlapping-interval pause engine
 * -------------------------------------------------------------------------- */

static bool compute_merged_pause_locked(int64_t sim_ns, int64_t *start_out, int64_t *end_out, bool *freeze_out) {
    bool found = false;
    int64_t merged_start = 0;
    int64_t merged_end = 0;
    bool any_freeze = false;

    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const SimfaultsRule *r = &simfaults.rules[i].rule;
        if (r->kind != SIMFAULTS_RULE_PAUSE) continue;
        int64_t s_ns = (int64_t)r->u.pause.start_ms * SIMFAULTS_NS_PER_MS;
        int64_t e_ns = (int64_t)r->u.pause.end_ms * SIMFAULTS_NS_PER_MS;
        if (s_ns <= sim_ns && sim_ns < e_ns) {
            if (!found) {
                found = true;
                merged_start = s_ns;
                merged_end = e_ns;
                any_freeze = r->u.pause.freeze_monotonic;
            } else {
                if (s_ns < merged_start) merged_start = s_ns;
                if (e_ns > merged_end) merged_end = e_ns;
                if (r->u.pause.freeze_monotonic) any_freeze = true;
            }
        }
    }

    if (!found) return false;

    /* Fixed-point expansion over overlapping or contiguous PAUSE intervals. */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0; i < simfaults.rule_count; i++) {
            const SimfaultsRule *r = &simfaults.rules[i].rule;
            if (r->kind != SIMFAULTS_RULE_PAUSE) continue;
            int64_t s_ns = (int64_t)r->u.pause.start_ms * SIMFAULTS_NS_PER_MS;
            int64_t e_ns = (int64_t)r->u.pause.end_ms * SIMFAULTS_NS_PER_MS;
            if (s_ns <= merged_end && e_ns >= merged_start) {
                if (s_ns < merged_start) {
                    merged_start = s_ns;
                    changed = true;
                }
                if (e_ns > merged_end) {
                    merged_end = e_ns;
                    changed = true;
                }
                if (r->u.pause.freeze_monotonic && !any_freeze) {
                    any_freeze = true;
                    changed = true;
                }
            }
        }
    }

    *start_out = merged_start;
    *end_out = merged_end;
    *freeze_out = any_freeze;
    return true;
}

static int64_t next_pause_start_after_locked(int64_t sim_ns) {
    int64_t best = INT64_MAX;
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const SimfaultsRule *r = &simfaults.rules[i].rule;
        if (r->kind != SIMFAULTS_RULE_PAUSE) continue;
        int64_t s_ns = (int64_t)r->u.pause.start_ms * SIMFAULTS_NS_PER_MS;
        if (s_ns > sim_ns && s_ns < best) best = s_ns;
    }
    return best;
}

static void publish_clock_snap_locked(void) {
    int64_t cur = simfaults.cursor_sim_ns;
    int64_t rt_ppm = 0;
    int64_t mono_ppm = 0;
    bool mono_frozen = false;
    bool in_pause = simfaults.in_pause_episode;
    int64_t next_rule = INT64_MAX;

    if (atomic_load_explicit(&g_clock_or_pause_rule_count, memory_order_relaxed) != 0u) {
        rt_ppm = active_skew_ppm_locked(cur, SIMFAULTS_CLOCK_REALTIME);
        mono_frozen = is_mono_frozen_locked(cur);
        if (!mono_frozen) {
            mono_ppm = active_skew_ppm_locked(cur, SIMFAULTS_CLOCK_MONOTONIC);
        }
        if (!in_pause) {
            int64_t ps = 0;
            int64_t pe = 0;
            bool pf = false;
            in_pause = compute_merged_pause_locked(cur, &ps, &pe, &pf);
        }
        next_rule = find_next_clock_breakpoint_locked(cur, INT64_MAX);
        int64_t next_pause = next_pause_start_after_locked(cur);
        if (next_pause < next_rule) next_rule = next_pause;
    }

    bool has_partition = atomic_load_explicit(&g_partition_rule_count, memory_order_relaxed) != 0u;
    if (has_partition) {
        int64_t next_part = find_next_partition_transition_after_locked(cur);
        if (next_part < next_rule) next_rule = next_part;
    }

    int64_t next_live_poll = INT64_MAX;
    if (simfaults.live_enabled) {
        if (simfaults.last_live_poll_sim_ns == INT64_MIN) {
            next_live_poll = INT64_MIN;
        } else if (simfaults.last_live_poll_sim_ns > INT64_MAX - SIMFAULTS_LIVE_FAST_POLL_NS) {
            next_live_poll = INT64_MAX;
        } else {
            next_live_poll = simfaults.last_live_poll_sim_ns + SIMFAULTS_LIVE_FAST_POLL_NS;
        }
    }

    uint32_t flags = 0u;
    if (in_pause) flags |= SIMFAULTS_SNAP_IN_PAUSE;
    if (mono_frozen) flags |= SIMFAULTS_SNAP_MONO_FROZEN;
    if (simfaults.fixed_rt_enabled) flags |= SIMFAULTS_SNAP_FIXED_RT;
    if (has_partition) flags |= SIMFAULTS_SNAP_HAS_PARTITION;
    if (atomic_load_explicit(&g_sock_io_fault_rule_count, memory_order_relaxed) != 0u) {
        flags |= SIMFAULTS_SNAP_HAS_SOCK_IO_FAULT;
    }

    uint64_t seq = atomic_load_explicit(&g_clock_snap.seq, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.seq, seq + 1u, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);

    atomic_store_explicit(&g_clock_snap.cursor_sim_ns, cur, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.v_rt_ns, simfaults.v_rt_ns, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.v_mono_ns, simfaults.v_mono_ns, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.rt_skew_rem, simfaults.rt_skew_rem, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.mono_skew_rem, simfaults.mono_skew_rem, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.rt_ppm, rt_ppm, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.mono_ppm, mono_ppm, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.next_rule_sim_ns, next_rule, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.next_live_poll_sim_ns, next_live_poll, memory_order_relaxed);
    atomic_store_explicit(&g_clock_snap.flags, flags, memory_order_relaxed);

    atomic_store_explicit(&g_clock_snap.seq, seq + 2u, memory_order_release);
}

static bool try_read_clock_snap(struct simfaultsClockSnapPlain *out) {
    for (int tries = 0; tries < 8; tries++) {
        uint64_t s1 = atomic_load_explicit(&g_clock_snap.seq, memory_order_acquire);
        if (s1 == 0u || (s1 & 1u) != 0u) {
            if (tries >= 3) return false;
            continue;
        }
        out->cursor_sim_ns = atomic_load_explicit(&g_clock_snap.cursor_sim_ns, memory_order_relaxed);
        out->v_rt_ns = atomic_load_explicit(&g_clock_snap.v_rt_ns, memory_order_relaxed);
        out->v_mono_ns = atomic_load_explicit(&g_clock_snap.v_mono_ns, memory_order_relaxed);
        out->rt_skew_rem = atomic_load_explicit(&g_clock_snap.rt_skew_rem, memory_order_relaxed);
        out->mono_skew_rem = atomic_load_explicit(&g_clock_snap.mono_skew_rem, memory_order_relaxed);
        out->rt_ppm = atomic_load_explicit(&g_clock_snap.rt_ppm, memory_order_relaxed);
        out->mono_ppm = atomic_load_explicit(&g_clock_snap.mono_ppm, memory_order_relaxed);
        out->next_rule_sim_ns = atomic_load_explicit(&g_clock_snap.next_rule_sim_ns, memory_order_relaxed);
        out->next_live_poll_sim_ns = atomic_load_explicit(&g_clock_snap.next_live_poll_sim_ns, memory_order_relaxed);
        out->flags = atomic_load_explicit(&g_clock_snap.flags, memory_order_relaxed);
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&g_clock_snap.seq, memory_order_relaxed);
        if (s1 == s2) return true;
    }
    return false;
}

static int64_t eval_clock_from_snap(const struct simfaultsClockSnapPlain *snap,
                                    int64_t now_sim,
                                    enum simfaultsClockQuery query) {
    if (query == SIMFAULTS_QUERY_PAUSE_ONLY) return 0;
    if (query == SIMFAULTS_QUERY_REALTIME && (snap->flags & SIMFAULTS_SNAP_FIXED_RT) != 0u) {
        return simfaults.fixed_rt_ns;
    }
    int64_t dt = (now_sim > snap->cursor_sim_ns) ? (now_sim - snap->cursor_sim_ns) : 0;
    if (query == SIMFAULTS_QUERY_REALTIME) {
        if (snap->rt_ppm == 0) return snap->v_rt_ns + dt;
        __int128 num = (__int128)dt * (__int128)snap->rt_ppm + (__int128)snap->rt_skew_rem;
        int64_t extra = (int64_t)(num / 1000000);
        return snap->v_rt_ns + dt + extra;
    }
    int64_t v = snap->v_mono_ns;
    if ((snap->flags & SIMFAULTS_SNAP_MONO_FROZEN) == 0u) {
        if (snap->mono_ppm == 0) {
            v += dt;
        } else {
            __int128 num = (__int128)dt * (__int128)snap->mono_ppm + (__int128)snap->mono_skew_rem;
            int64_t extra = (int64_t)(num / 1000000);
            v += dt + extra;
            if (v < 0) v = 0;
        }
    }
    if (query == SIMFAULTS_QUERY_BOOTTIME) {
        v += simfaults.init_boottime_offset_ns;
    }
    return v;
}

static int64_t read_query_locked(enum simfaultsClockQuery query) {
    switch (query) {
    case SIMFAULTS_QUERY_PAUSE_ONLY: return 0;
    case SIMFAULTS_QUERY_REALTIME:
        return simfaults.fixed_rt_enabled ? simfaults.fixed_rt_ns : simfaults.v_rt_ns;
    case SIMFAULTS_QUERY_MONOTONIC:
        return simfaults.v_mono_ns;
    case SIMFAULTS_QUERY_BOOTTIME:
        return simfaults.v_mono_ns + simfaults.init_boottime_offset_ns;
    }
    return 0;
}

static bool try_clock_fast_path(enum simfaultsClockQuery query,
                                bool check_pause,
                                int64_t *out_ns,
                                bool *claimed_live_poll_out) {
    *claimed_live_poll_out = false;
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    struct simfaultsClockSnapPlain snap;
    if (!try_read_clock_snap(&snap)) return false;
    if (check_pause && (snap.flags & SIMFAULTS_SNAP_IN_PAUSE) != 0u) return false;
    if (now_sim >= snap.next_rule_sim_ns) return false;
    if (now_sim < snap.next_live_poll_sim_ns) {
        maybe_emit_fd_epoll_summary(now_sim);
        *out_ns = eval_clock_from_snap(&snap, now_sim, query);
        return true;
    }
    /* Single-winner atomic exchange for the 1ms SIMFAULTS_LIVE poll so concurrent
     * threads never pile onto simfaults.lock while one winner executes pread(). */
    if (atomic_exchange_explicit(&g_live_poll_busy, 1u, memory_order_acq_rel) != 0u) {
        maybe_emit_fd_epoll_summary(now_sim);
        *out_ns = eval_clock_from_snap(&snap, now_sim, query);
        return true;
    }
    *claimed_live_poll_out = true;
    return false;
}

static int64_t simfaults_pause_and_read_clock(enum simfaultsClockQuery query) {
    int saved_errno = errno;
    /* Keep non-cancellation-point clock queries and internal pause/live-poll
     * state transitions atomic with respect to pthread_cancel(). */
    int old_cancel = simfaults_cancel_disable();
    int64_t fast_ns = 0;
    bool we_own_live_poll = false;
    if (try_clock_fast_path(query, true, &fast_ns, &we_own_live_poll)) {
        simfaults_cancel_restore(old_cancel);
        errno = saved_errno;
        return fast_ns;
    }

    bool entered = false;
    simfaults_state_lock();
    for (;;) {
        int64_t now_raw_mono = raw_clock_ns(CLOCK_MONOTONIC);
        int64_t now_sim = now_raw_mono - simfaults.origin_ns;
        reload_live_locked(now_sim, entered);
        advance_clocks_locked(now_sim);

        int64_t m_start = 0;
        int64_t m_end = 0;
        bool m_freeze = false;
        if (!compute_merged_pause_locked(now_sim, &m_start, &m_end, &m_freeze)) {
            if (entered) {
                simfaults.pause_active_threads--;
                if (simfaults.in_pause_episode && simfaults.pause_active_threads <= 0) {
                    simfaults.pause_active_threads = 0;
                    simfaults.in_pause_episode = false;
                    uint64_t dur_us = (now_sim > simfaults.pause_ep_enter_sim_ns)
                                          ? (uint64_t)((now_sim - simfaults.pause_ep_enter_sim_ns) / SIMFAULTS_NS_PER_US)
                                          : 0u;
                    trace_emit_pause_exit(now_sim,
                                          simfaults.pause_ep_start_ns,
                                          simfaults.pause_ep_end_ns,
                                          simfaults.pause_ep_freeze_mono,
                                          dur_us);
                }
            }
            publish_clock_snap_locked();
            if (we_own_live_poll) {
                atomic_store_explicit(&g_live_poll_busy, 0u, memory_order_release);
                we_own_live_poll = false;
            }
            int64_t result = read_query_locked(query);
            simfaults_state_unlock();
            maybe_emit_fd_epoll_summary(now_sim);
            simfaults_cancel_restore(old_cancel);
            errno = saved_errno;
            return result;
        }

        if (!entered) {
            entered = true;
            if (!simfaults.in_pause_episode) {
                simfaults.in_pause_episode = true;
                simfaults.pause_ep_start_ns = m_start;
                simfaults.pause_ep_end_ns = m_end;
                simfaults.pause_ep_enter_sim_ns = now_sim;
                simfaults.pause_ep_freeze_mono = m_freeze;
                trace_emit_pause_enter(now_sim, m_start, m_end, m_freeze);
            } else {
                if (m_end > simfaults.pause_ep_end_ns) simfaults.pause_ep_end_ns = m_end;
                if (m_freeze) simfaults.pause_ep_freeze_mono = true;
            }
            simfaults.pause_active_threads++;
        } else {
            if (m_end > simfaults.pause_ep_end_ns) simfaults.pause_ep_end_ns = m_end;
            if (m_freeze) simfaults.pause_ep_freeze_mono = true;
        }

        publish_clock_snap_locked();
        if (we_own_live_poll) {
            atomic_store_explicit(&g_live_poll_busy, 0u, memory_order_release);
            we_own_live_poll = false;
        }

        int64_t wake_sim = m_end;
        if (simfaults.live_enabled && wake_sim - now_sim > SIMFAULTS_LIVE_POLL_SLICE_NS) {
            wake_sim = now_sim + SIMFAULTS_LIVE_POLL_SLICE_NS;
        }
        int64_t wake_abs_mono = simfaults.origin_ns + wake_sim;
        simfaults_state_unlock();

        struct timespec wake_ts = ns_to_ts(wake_abs_mono);
        (void)simfaults.syms.clock_nanosleep_f(CLOCK_MONOTONIC, TIMER_ABSTIME, &wake_ts, NULL);

        simfaults_state_lock();
    }
}

static int64_t simfaults_read_clock_no_pause(enum simfaultsClockQuery query) {
    if (query == SIMFAULTS_QUERY_REALTIME && simfaults.fixed_rt_enabled) {
        return simfaults.fixed_rt_ns;
    }
    int saved_errno = errno;
    int old_cancel = simfaults_cancel_disable();
    int64_t fast_ns = 0;
    bool we_own_live_poll = false;
    if (try_clock_fast_path(query, false, &fast_ns, &we_own_live_poll)) {
        simfaults_cancel_restore(old_cancel);
        errno = saved_errno;
        return fast_ns;
    }

    simfaults_state_lock();
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    reload_live_locked(now_sim, false);
    advance_clocks_locked(now_sim);
    publish_clock_snap_locked();
    if (we_own_live_poll) {
        atomic_store_explicit(&g_live_poll_busy, 0u, memory_order_release);
    }
    int64_t result = read_query_locked(query);
    simfaults_state_unlock();
    maybe_emit_fd_epoll_summary(now_sim);
    simfaults_cancel_restore(old_cancel);
    errno = saved_errno;
    return result;
}

static void simfaults_maybe_pause(void) {
    (void)simfaults_pause_and_read_clock(SIMFAULTS_QUERY_PAUSE_ONLY);
}

/* --------------------------------------------------------------------------
 * pthread_cond_t clock registry (open-addressed with backward-shift delete)
 * -------------------------------------------------------------------------- */

static size_t cond_hash(uintptr_t key) {
    uint64_t x = (uint64_t)key;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return (size_t)(x & (SIMFAULTS_COND_TABLE_CAP - 1));
}

static void cond_clock_set(const pthread_cond_t *cond, clockid_t clk) {
    uintptr_t key = (uintptr_t)cond;
    pthread_mutex_lock(&simfaults.cond_lock);
    size_t mask = SIMFAULTS_COND_TABLE_CAP - 1;
    size_t idx = cond_hash(key);
    for (size_t step = 0; step < SIMFAULTS_COND_TABLE_CAP; step++) {
        struct simfaultsCondSlot *slot = &simfaults.cond_table[idx];
        if (!slot->occupied) {
            if (simfaults.cond_count + 1 < SIMFAULTS_COND_TABLE_CAP) {
                slot->key = key;
                slot->clock = clk;
                slot->occupied = true;
                simfaults.cond_count++;
            }
            break;
        }
        if (slot->key == key) {
            slot->clock = clk;
            break;
        }
        idx = (idx + 1) & mask;
    }
    pthread_mutex_unlock(&simfaults.cond_lock);
}

static void cond_clock_del(const pthread_cond_t *cond) {
    uintptr_t key = (uintptr_t)cond;
    pthread_mutex_lock(&simfaults.cond_lock);
    size_t mask = SIMFAULTS_COND_TABLE_CAP - 1;
    size_t idx = cond_hash(key);
    for (size_t step = 0; step < SIMFAULTS_COND_TABLE_CAP; step++) {
        struct simfaultsCondSlot *slot = &simfaults.cond_table[idx];
        if (!slot->occupied) break;
        if (slot->key == key) {
            size_t hole = idx;
            size_t cur = (idx + 1) & mask;
            while (simfaults.cond_table[cur].occupied) {
                size_t ideal = cond_hash(simfaults.cond_table[cur].key);
                /* Move cur into hole if hole lies cyclically in [ideal, cur). */
                bool in_range = (ideal <= cur) ? (hole >= ideal && hole < cur) : (hole >= ideal || hole < cur);
                if (in_range) {
                    simfaults.cond_table[hole] = simfaults.cond_table[cur];
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            simfaults.cond_table[hole].occupied = false;
            simfaults.cond_table[hole].key = 0;
            simfaults.cond_table[hole].clock = CLOCK_REALTIME;
            if (simfaults.cond_count > 0) simfaults.cond_count--;
            break;
        }
        idx = (idx + 1) & mask;
    }
    pthread_mutex_unlock(&simfaults.cond_lock);
}

static clockid_t cond_clock_get(const pthread_cond_t *cond) {
    uintptr_t key = (uintptr_t)cond;
    clockid_t clk = CLOCK_REALTIME;
    pthread_mutex_lock(&simfaults.cond_lock);
    size_t mask = SIMFAULTS_COND_TABLE_CAP - 1;
    size_t idx = cond_hash(key);
    for (size_t step = 0; step < SIMFAULTS_COND_TABLE_CAP; step++) {
        const struct simfaultsCondSlot *slot = &simfaults.cond_table[idx];
        if (!slot->occupied) break;
        if (slot->key == key) {
            clk = slot->clock;
            break;
        }
        idx = (idx + 1) & mask;
    }
    pthread_mutex_unlock(&simfaults.cond_lock);
    return clk;
}

/* --------------------------------------------------------------------------
 * Initialization & fork() safety
 * -------------------------------------------------------------------------- */

static void simfaults_atfork_prepare(void) {
    /* Enter pass-through mode while holding shim mutexes across fork() so any
     * other LD_PRELOAD library's atfork child handler (e.g. libsimdisk_preload
     * closing internal RPC FDs via RTLD_NEXT before simfaults_atfork_child runs)
     * never self-deadlocks on simfaults.fd_lock. */
    tls_in_shim++;
    simfaults_state_lock();
    pthread_mutex_lock(&simfaults.fd_lock);
    pthread_mutex_lock(&simfaults.cond_lock);
}

static void simfaults_atfork_parent(void) {
    pthread_mutex_unlock(&simfaults.cond_lock);
    pthread_mutex_unlock(&simfaults.fd_lock);
    simfaults_state_unlock();
    tls_in_shim--;
}

static void simfaults_atfork_child(void) {
    simfaults.is_fork_child = true;
    simfaults.pause_active_threads = 0;
    simfaults.in_pause_episode = false;
    atomic_store_explicit(&g_live_poll_busy, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_next_fd_summary_sim_ns, INT64_MAX, memory_order_relaxed);
    /* Reset inherited parent FD/epoll accounting so closing inherited FDs in a
     * fork child (e.g. BGSAVE / BGREWRITEAOF) never triggers false positives. */
    for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
        if (simfaults.epolls[i].active) {
            int epfd = simfaults.epolls[i].epfd;
            if (epfd >= 0 && epfd < SIMFAULTS_MAX_FDS) {
                atomic_store_explicit(&g_fd_is_epoll[epfd], 0u, memory_order_relaxed);
            }
            for (size_t j = 0; j < simfaults.epolls[i].count; j++) {
                int wfd = simfaults.epolls[i].watches[j].fd;
                if (wfd >= 0 && wfd < SIMFAULTS_MAX_FDS) {
                    simfaults.fds[wfd].epoll_refcount = 0;
                    atomic_store_explicit(&g_fd_in_epoll[wfd], 0u, memory_order_relaxed);
                }
            }
            simfaults.epolls[i].watches = NULL;
            simfaults.epolls[i].count = 0;
            simfaults.epolls[i].cap = 0;
            simfaults.epolls[i].active = false;
            simfaults.epolls[i].epfd = -1;
        }
    }
    for (int fd = 0; fd < SIMFAULTS_MAX_FDS; fd++) {
        if (atomic_load_explicit(&g_fd_is_inet[fd], memory_order_relaxed) != 0u ||
            atomic_load_explicit(&g_fd_in_epoll[fd], memory_order_relaxed) != 0u ||
            atomic_load_explicit(&g_fd_is_tcp_io[fd], memory_order_relaxed) != 0u) {
            simfaults.fds[fd].is_listener = false;
            simfaults.fds[fd].is_accepted_tcp = false;
            simfaults.fds[fd].is_connect_tcp = false;
            simfaults.fds[fd].epoll_refcount = 0;
            atomic_store_explicit(&g_fd_in_epoll[fd], 0u, memory_order_relaxed);
            atomic_store_explicit(&g_fd_is_tcp_io[fd], 0u, memory_order_relaxed);
        }
    }
    simfaults.open_accepted_tcp_fds = 0;
    simfaults.open_connect_tcp_fds = 0;
    simfaults.epoll_registered_fds = 0;
    simfaults.total_accepts = 0;
    simfaults.total_closes = 0;
    simfaults.close_while_in_epoll_count = 0;
    /* Fork children (e.g. BGSAVE / BGREWRITEAOF) must not duplicate parent
     * clock/pause/partition transitions into SIMFAULTS_TRACE_FILE. */
    if (simfaults.trace_fd >= 0) {
        (void)raw_close_fd(simfaults.trace_fd);
        simfaults.trace_fd = -1;
    }
    publish_clock_snap_locked();
    pthread_mutex_unlock(&simfaults.cond_lock);
    pthread_mutex_unlock(&simfaults.fd_lock);
    simfaults_state_lock_reset_child();
    tls_in_shim = 0;
}

static void simfaults_validate_check_endpoints(const char *list) {
    if (!list || list[0] == '\0') return;
    const char *p = list;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        const char *comma = strchr(p, ',');
        const char *end = comma ? comma : (p + strlen(p));
        while (end > p && isspace((unsigned char)end[-1])) end--;
        size_t len = (size_t)(end - p);
        if (len == 0 || len >= SIMFAULTS_MAX_NODE_NAME) {
            simfaults_fatal("invalid endpoint token in SIMFAULTS_CHECK_ENDPOINTS");
        }
        char tok[SIMFAULTS_MAX_NODE_NAME];
        memcpy(tok, p, len);
        tok[len] = '\0';
        uint32_t ip = 0;
        bool is_wild = false;
        if (simfaults_resolve_endpoint(&simfaults.node_map, tok, &ip, &is_wild) != 0) {
            char msg[160];
            snprintf(msg, sizeof(msg), "unknown endpoint '%s' in SIMFAULTS_NODE_MAP", tok);
            simfaults_fatal(msg);
        }
        if (!comma) break;
        p = comma + 1;
    }
}

static void mark_logged_line_locked(const char *line) {
    char needle[256];
    for (size_t i = 0; i < simfaults.rule_count; i++) {
        struct simfaultsRuleEntry *e = &simfaults.rules[i];
        if (e->already_logged) continue;
        int n = 0;
        if (e->rule.kind == SIMFAULTS_RULE_CLOCK_SET) {
            n = snprintf(needle,
                         sizeof(needle),
                         "\"event\":\"clock_set\",\"clock\":\"realtime\",\"wall_ms\":%" PRId64 "}",
                         e->rule.u.clock_set.wall_ms);
        } else if (e->rule.kind == SIMFAULTS_RULE_CLOCK_STEP) {
            n = snprintf(needle,
                         sizeof(needle),
                         "\"event\":\"clock_step\",\"clock\":\"%s\",\"delta_us\":%" PRId64 "}",
                         simfaults_clock_target_str(e->rule.u.clock_step.clock),
                         e->rule.u.clock_step.delta_us);
        } else if (e->rule.kind == SIMFAULTS_RULE_CLOCK_SKEW) {
            n = snprintf(needle,
                         sizeof(needle),
                         "\"event\":\"clock_skew\",\"clock\":\"%s\",\"ppm\":%" PRId32
                         ",\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64 "}",
                         simfaults_clock_target_str(e->rule.u.clock_skew.clock),
                         e->rule.u.clock_skew.ppm,
                         e->rule.u.clock_skew.start_ms,
                         e->rule.u.clock_skew.end_ms);
        } else if (e->rule.kind == SIMFAULTS_RULE_PARTITION) {
            n = snprintf(needle,
                         sizeof(needle),
                         "\"event\":\"partition_apply\",\"start_ms\":%" PRIu64 ",\"end_ms\":%" PRIu64
                         ",\"src\":\"%s\",\"dst\":\"%s\"",
                         e->rule.u.partition.start_ms,
                         e->rule.u.partition.end_ms,
                         e->rule.u.partition.src.node,
                         e->rule.u.partition.dst.node);
        } else {
            continue;
        }
        if (n > 0 && (size_t)n < sizeof(needle) && strstr(line, needle) != NULL) {
            e->already_logged = true;
            return;
        }
    }
}

static void mark_already_logged_rules_locked(const char *trace_path) {
    if (!trace_path || trace_path[0] == '\0' || simfaults.rule_count == 0) return;
    int fd = raw_open_ro(trace_path);
    if (fd < 0) return;

    char buf[2048];
    char line[1024];
    size_t line_len = 0;
    for (;;) {
        ssize_t n = raw_read_fd(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                if (line_len > 0) mark_logged_line_locked(line);
                line_len = 0;
            } else if (line_len + 1 < sizeof(line)) {
                line[line_len++] = c;
            }
        }
    }
    if (line_len > 0) {
        line[line_len] = '\0';
        mark_logged_line_locked(line);
    }
    (void)raw_close_fd(fd);
}

static void add_exempt_ip(uint32_t ip_net) {
    if (ip_net == 0) return;
    for (size_t i = 0; i < simfaults.exempt_ip_count; i++) {
        if (simfaults.exempt_ips[i] == ip_net) return;
    }
    if (simfaults.exempt_ip_count < SIMFAULTS_MAX_EXEMPT_IPS) {
        simfaults.exempt_ips[simfaults.exempt_ip_count++] = ip_net;
    }
}

static void add_exempt_ip_str(const char *host_or_hostport) {
    if (!host_or_hostport || host_or_hostport[0] == '\0') return;
    char buf[64];
    const char *colon = strchr(host_or_hostport, ':');
    size_t len = colon ? (size_t)(colon - host_or_hostport) : strlen(host_or_hostport);
    if (len == 0 || len >= sizeof(buf)) return;
    memcpy(buf, host_or_hostport, len);
    buf[len] = '\0';
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) == 1 && a.s_addr != 0) {
        add_exempt_ip(a.s_addr);
    }
}

static void add_simdisk_host_ip(uint32_t ip_net) {
    if (ip_net == 0) return;
    for (size_t i = 0; i < simfaults.simdisk_host_ip_count; i++) {
        if (simfaults.simdisk_host_ips[i] == ip_net) return;
    }
    if (simfaults.simdisk_host_ip_count < SIMFAULTS_MAX_EXEMPT_IPS) {
        simfaults.simdisk_host_ips[simfaults.simdisk_host_ip_count++] = ip_net;
    }
}

static void add_simdisk_host_ip_str(const char *host_or_hostport) {
    if (!host_or_hostport || host_or_hostport[0] == '\0') return;
    char buf[64];
    const char *colon = strchr(host_or_hostport, ':');
    size_t len = colon ? (size_t)(colon - host_or_hostport) : strlen(host_or_hostport);
    if (len == 0 || len >= sizeof(buf)) return;
    memcpy(buf, host_or_hostport, len);
    buf[len] = '\0';
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) == 1 && a.s_addr != 0) {
        add_simdisk_host_ip(a.s_addr);
    }
}

static void parse_simdisk_addr_env(const char *spec) {
    if (!spec || spec[0] == '\0') return;
    char buf[64];
    const char *colon = strchr(spec, ':');
    size_t len = colon ? (size_t)(colon - spec) : strlen(spec);
    if (len == 0 || len >= sizeof(buf)) return;
    memcpy(buf, spec, len);
    buf[len] = '\0';

    struct in_addr a;
    if (strcmp(buf, "localhost") == 0) {
        if (inet_pton(AF_INET, "127.0.0.1", &a) != 1) return;
    } else {
        if (inet_pton(AF_INET, buf, &a) != 1 || a.s_addr == 0) return;
    }

    uint16_t port = 0;
    if (colon != NULL && colon[1] != '\0') {
        uint32_t p32 = 0;
        if (simfaults_parse_u32_strict(colon + 1, &p32) && p32 > 0 && p32 <= 65535u) {
            port = (uint16_t)p32;
        }
    }
    simfaults.simdisk_addr_ip_net = a.s_addr;
    simfaults.simdisk_addr_port = port;
    simfaults.has_simdisk_addr = true;
}

static bool is_internal_rpc_peer(uint32_t ip_net, uint16_t port) {
    if (ip_net == 0) return false;
    if (simfaults.has_simdisk_addr && ip_net == simfaults.simdisk_addr_ip_net &&
        (simfaults.simdisk_addr_port == 0 || port == simfaults.simdisk_addr_port)) {
        return true;
    }
    for (size_t i = 0; i < simfaults.simdisk_host_ip_count; i++) {
        if (simfaults.simdisk_host_ips[i] == ip_net) return true;
    }
    return false;
}

static bool simfaults_planted_bug_token_match(const char *env_val, const char *name) {
    if (!env_val || !name || name[0] == '\0') return false;
    size_t nlen = strlen(name);
    const char *p = env_val;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        if ((size_t)(p - start) == nlen && memcmp(start, name, nlen) == 0) {
            return true;
        }
    }
    return false;
}

/* Negative-control wire mutator for `VALKEY_DST_PLANTED_BUG=replica_truncate_psync_offset`:
 * rewrites an outgoing RESP `PSYNC <40-hex-replid> <offset>` frame with `<offset> > 1`
 * to `<offset> = 1`, exercising `ReplicaLineage` without any server-side fault hooks. */
static bool maybe_rewrite_psync_offset(const void *buf,
                                       size_t count,
                                       char *out_buf,
                                       size_t out_cap,
                                       size_t *out_len) {
    if (!buf || count <= 68 || count > 256) return false;
    const char *p = (const char *)buf;
    if (memcmp(p, "*3\r\n$5\r\nPSYNC\r\n$40\r\n", 20) != 0 &&
        memcmp(p, "*4\r\n$5\r\nPSYNC\r\n$40\r\n", 20) != 0) {
        return false;
    }
    if (p[60] != '\r' || p[61] != '\n' || p[62] != '$') return false;

    size_t idx = 63;
    size_t arg_len = 0;
    size_t len_digits = 0;
    while (idx < count && p[idx] >= '0' && p[idx] <= '9') {
        arg_len = arg_len * 10u + (size_t)(p[idx] - '0');
        len_digits++;
        idx++;
        if (len_digits > 4) return false;
    }
    if (len_digits == 0 || arg_len == 0 || arg_len > 20) return false;
    if (idx + 2 + arg_len + 2 > count) return false;
    if (p[idx] != '\r' || p[idx + 1] != '\n') return false;

    size_t off_start = idx + 2;
    size_t off_end = off_start + arg_len;
    if (p[off_end] != '\r' || p[off_end + 1] != '\n') return false;

    uint64_t off_val = 0;
    for (size_t j = off_start; j < off_end; j++) {
        if (p[j] < '0' || p[j] > '9') return false;
        if (off_val > (UINT64_MAX - 9u) / 10u) return false;
        off_val = off_val * 10u + (uint64_t)(p[j] - '0');
    }
    if (off_val <= 1u) return false;

    size_t tail_start = off_end + 2;
    size_t tail_len = count - tail_start;
    size_t total = 62u + 7u + tail_len;
    if (total > out_cap) return false;

    memcpy(out_buf, p, 62u);
    memcpy(out_buf + 62u, "$1\r\n1\r\n", 7u);
    if (tail_len > 0) {
        memcpy(out_buf + 69u, p + tail_start, tail_len);
    }
    *out_len = total;
    return true;
}

static void simfaults_init_impl(void) {
    int old_cancel = simfaults_cancel_disable();
    tls_in_shim++;

    /* Resolve syscall & basic FD ops first so internal helpers never recurse. */
    simfaults.syms.syscall_f = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
    simfaults.syms.open_f = (open_fn)dlsym(RTLD_NEXT, "open");
    simfaults.syms.open64_f = (open_fn)dlsym(RTLD_NEXT, "open64");
    simfaults.syms.openat_f = (openat_fn)dlsym(RTLD_NEXT, "openat");
    simfaults.syms.openat64_f = (openat_fn)dlsym(RTLD_NEXT, "openat64");
    simfaults.syms.creat_f = (creat_fn)dlsym(RTLD_NEXT, "creat");
    simfaults.syms.creat64_f = (creat_fn)dlsym(RTLD_NEXT, "creat64");
    simfaults.syms.read_f = (read_fn)dlsym(RTLD_NEXT, "read");
    simfaults.syms.pread_f = (pread_fn)dlsym(RTLD_NEXT, "pread");
    simfaults.syms.write_f = (write_fn)dlsym(RTLD_NEXT, "write");
    simfaults.syms.close_f = (close_fn)dlsym(RTLD_NEXT, "close");

    simfaults.syms.clock_gettime_f = (clock_gettime_fn)dlsym(RTLD_NEXT, "clock_gettime");
    simfaults.syms.gettimeofday_f = (gettimeofday_fn)dlsym(RTLD_NEXT, "gettimeofday");
    simfaults.syms.time_f = (time_fn)dlsym(RTLD_NEXT, "time");
    simfaults.syms.timespec_get_f = (timespec_get_fn)dlsym(RTLD_NEXT, "timespec_get");
    simfaults.syms.epoll_create_f = (epoll_create_fn)dlsym(RTLD_NEXT, "epoll_create");
    simfaults.syms.epoll_create1_f = (epoll_create1_fn)dlsym(RTLD_NEXT, "epoll_create1");
    simfaults.syms.epoll_ctl_f = (epoll_ctl_fn)dlsym(RTLD_NEXT, "epoll_ctl");
    simfaults.syms.epoll_wait_f = (epoll_wait_fn)dlsym(RTLD_NEXT, "epoll_wait");
    simfaults.syms.epoll_pwait_f = (epoll_pwait_fn)dlsym(RTLD_NEXT, "epoll_pwait");
    simfaults.syms.poll_f = (poll_fn)dlsym(RTLD_NEXT, "poll");
    simfaults.syms.ppoll_f = (ppoll_fn)dlsym(RTLD_NEXT, "ppoll");
    simfaults.syms.select_f = (select_fn)dlsym(RTLD_NEXT, "select");
    simfaults.syms.pselect_f = (pselect_fn)dlsym(RTLD_NEXT, "pselect");
    simfaults.syms.nanosleep_f = (nanosleep_fn)dlsym(RTLD_NEXT, "nanosleep");
    simfaults.syms.clock_nanosleep_f = (clock_nanosleep_fn)dlsym(RTLD_NEXT, "clock_nanosleep");
    simfaults.syms.usleep_f = (usleep_fn)dlsym(RTLD_NEXT, "usleep");
    simfaults.syms.pthread_cond_init_f = (pthread_cond_init_fn)resolve_cond_sym("pthread_cond_init");
    simfaults.syms.pthread_cond_destroy_f = (pthread_cond_destroy_fn)resolve_cond_sym("pthread_cond_destroy");
    simfaults.syms.pthread_cond_timedwait_f = (pthread_cond_timedwait_fn)resolve_cond_sym("pthread_cond_timedwait");

    simfaults.syms.socket_f = (socket_fn)dlsym(RTLD_NEXT, "socket");
    simfaults.syms.socketpair_f = (socketpair_fn)dlsym(RTLD_NEXT, "socketpair");
    simfaults.syms.pipe_f = (pipe_fn)dlsym(RTLD_NEXT, "pipe");
    simfaults.syms.pipe2_f = (pipe2_fn)dlsym(RTLD_NEXT, "pipe2");
    simfaults.syms.eventfd_f = (eventfd_fn)dlsym(RTLD_NEXT, "eventfd");
    simfaults.syms.dup_f = (dup_fn)dlsym(RTLD_NEXT, "dup");
    simfaults.syms.dup2_f = (dup2_fn)dlsym(RTLD_NEXT, "dup2");
    simfaults.syms.dup3_f = (dup3_fn)dlsym(RTLD_NEXT, "dup3");
    simfaults.syms.fcntl_f = (fcntl_fn)dlsym(RTLD_NEXT, "fcntl");
    simfaults.syms.fcntl64_f = (fcntl_fn)dlsym(RTLD_NEXT, "fcntl64");
    simfaults.syms.connect_f = (connect_fn)dlsym(RTLD_NEXT, "connect");
    simfaults.syms.bind_f = (bind_fn)dlsym(RTLD_NEXT, "bind");
    simfaults.syms.listen_f = (listen_fn)dlsym(RTLD_NEXT, "listen");
    simfaults.syms.accept_f = (accept_fn)dlsym(RTLD_NEXT, "accept");
    simfaults.syms.accept4_f = (accept4_fn)dlsym(RTLD_NEXT, "accept4");
    simfaults.syms.getpeername_f = (getpeername_fn)dlsym(RTLD_NEXT, "getpeername");
    simfaults.syms.getsockname_f = (getsockname_fn)dlsym(RTLD_NEXT, "getsockname");
    simfaults.syms.getsockopt_f = (getsockopt_fn)dlsym(RTLD_NEXT, "getsockopt");
    simfaults.syms.readv_f = (readv_fn)dlsym(RTLD_NEXT, "readv");
    simfaults.syms.recv_f = (recv_fn)dlsym(RTLD_NEXT, "recv");
    simfaults.syms.recvfrom_f = (recvfrom_fn)dlsym(RTLD_NEXT, "recvfrom");
    simfaults.syms.recvmsg_f = (recvmsg_fn)dlsym(RTLD_NEXT, "recvmsg");
    simfaults.syms.writev_f = (writev_fn)dlsym(RTLD_NEXT, "writev");
    simfaults.syms.send_f = (send_fn)dlsym(RTLD_NEXT, "send");
    simfaults.syms.sendto_f = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
    simfaults.syms.sendmsg_f = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");

    const char *nid = getenv("SIMFAULTS_NODE_ID");
    if (!nid || nid[0] == '\0') nid = getenv("VALKEY_DST_NODE_ID");
    if (!nid || nid[0] == '\0') nid = "n1";
    snprintf(simfaults.node_id, sizeof(simfaults.node_id), "%s", nid);
    json_escape_string(simfaults.node_id, simfaults.node_id_json, sizeof(simfaults.node_id_json));

    simfaults.planted_replica_truncate_psync =
        simfaults_planted_bug_token_match(getenv("VALKEY_DST_PLANTED_BUG"), "replica_truncate_psync_offset");

    /* Strict SIMFAULTS_NODE_MAP parsing and self-endpoint resolution. */
    const char *map_env = getenv("SIMFAULTS_NODE_MAP");
    if (map_env && map_env[0] != '\0') {
        if (simfaults_parse_node_map(map_env, &simfaults.node_map) != 0) {
            simfaults_fatal("malformed SIMFAULTS_NODE_MAP");
        }
        uint32_t self_ip = 0;
        bool is_wild = false;
        if (simfaults_resolve_endpoint(&simfaults.node_map, simfaults.node_id, &self_ip, &is_wild) != 0 || is_wild) {
            char msg[160];
            snprintf(msg, sizeof(msg), "unknown SIMFAULTS_NODE_ID '%s' not present in SIMFAULTS_NODE_MAP", simfaults.node_id);
            simfaults_fatal(msg);
        }
        simfaults.self_ipv4_net = self_ip;
        simfaults.has_self_ipv4 = true;

        /* Unconditionally exempt simdisk host IP from network partitions. */
        uint32_t sd_ip = 0;
        bool sd_wild = false;
        if (simfaults_resolve_endpoint(&simfaults.node_map, "simdisk", &sd_ip, &sd_wild) == 0 && !sd_wild) {
            add_exempt_ip(sd_ip);
            add_simdisk_host_ip(sd_ip);
        }
    }
    const char *simdisk_addr_env = getenv("SIMDISK_ADDR");
    const char *simdisk_ip_env = getenv("SIMFAULTS_SIMDISK_IP");
    add_exempt_ip_str(simdisk_addr_env);
    add_exempt_ip_str(simdisk_ip_env);
    add_exempt_ip_str("11.0.0.100");
    parse_simdisk_addr_env(simdisk_addr_env);
    add_simdisk_host_ip_str(simdisk_ip_env);
    add_simdisk_host_ip_str("11.0.0.100");

    const char *check_eps = getenv("SIMFAULTS_CHECK_ENDPOINTS");
    if (check_eps && check_eps[0] != '\0') {
        simfaults_validate_check_endpoints(check_eps);
    }

    /* Fixed realtime pinning for offline snapshot verification. */
    const char *fixed_rt_env = getenv("SIMFAULTS_FIXED_REALTIME_MS");
    if (fixed_rt_env && fixed_rt_env[0] != '\0') {
        int64_t ms = 0;
        if (!simfaults_parse_i64_strict(fixed_rt_env, &ms)) {
            simfaults_fatal("invalid SIMFAULTS_FIXED_REALTIME_MS");
        }
        simfaults.fixed_rt_enabled = true;
        simfaults.fixed_rt_ns = ms * SIMFAULTS_NS_PER_MS;
    }

    /* Capture initial raw clocks and origin. */
    int64_t raw_mono = raw_clock_ns(CLOCK_MONOTONIC);
    int64_t raw_rt = raw_clock_ns(CLOCK_REALTIME);
    simfaults.init_mono_ns = raw_mono;
#ifdef CLOCK_BOOTTIME
    simfaults.init_boottime_offset_ns = raw_clock_ns(CLOCK_BOOTTIME) - raw_mono;
#else
    simfaults.init_boottime_offset_ns = 0;
#endif

    const char *origin_env = getenv("SIMFAULTS_ORIGIN_NS");
    if (simfaults_parse_origin_ns(origin_env, raw_mono, &simfaults.origin_ns) != 0) {
        simfaults_fatal("invalid SIMFAULTS_ORIGIN_NS");
    }

    int64_t init_sim_ns = raw_mono - simfaults.origin_ns;
    if (init_sim_ns >= 0) {
        simfaults.cursor_sim_ns = 0;
        simfaults.v_rt_ns = raw_rt - init_sim_ns;
        simfaults.v_mono_ns = raw_mono - init_sim_ns;
    } else {
        simfaults.cursor_sim_ns = init_sim_ns;
        simfaults.v_rt_ns = raw_rt;
        simfaults.v_mono_ns = raw_mono;
    }

    /* Open trace file (unbuffered O_APPEND). */
    const char *trace_env = getenv("SIMFAULTS_TRACE_FILE");
    if (trace_env && trace_env[0] != '\0') {
        int tfd = raw_open_append(trace_env);
        if (tfd < 0) {
            char msg[PATH_MAX + 64];
            snprintf(msg, sizeof(msg), "cannot open SIMFAULTS_TRACE_FILE '%s'", trace_env);
            simfaults_fatal(msg);
        }
        simfaults.trace_fd = tfd;
        int64_t first_summary = (init_sim_ns > INT64_MAX - SIMFAULTS_FD_SUMMARY_INTERVAL_NS)
                                    ? INT64_MAX
                                    : (init_sim_ns + SIMFAULTS_FD_SUMMARY_INTERVAL_NS);
        atomic_store_explicit(&g_next_fd_summary_sim_ns, first_summary, memory_order_release);
    }

    /* Load static config and register live file path. */
    const char *cfg_env = getenv("SIMFAULTS_CFG");
    if (cfg_env && cfg_env[0] != '\0') {
        load_cfg_file_locked(cfg_env);
    }

    const char *live_env = getenv("SIMFAULTS_LIVE");
    if (live_env && live_env[0] != '\0') {
        if (strlen(live_env) >= sizeof(simfaults.live_path)) {
            simfaults_fatal("SIMFAULTS_LIVE path too long");
        }
        snprintf(simfaults.live_path, sizeof(simfaults.live_path), "%s", live_env);
        simfaults.live_enabled = true;
        reload_live_locked(init_sim_ns, true);
    }

    /* On rebooted incarnations (boot_id > 1), deduplicate clock transitions
     * already emitted by prior boots while still emitting any transitions
     * injected while the node was down between boots. */
    const char *boot_env = getenv("VALKEY_DST_BOOT_ID");
    bool is_reboot = boot_env && strtoul(boot_env, NULL, 10) > 1;
    if (is_reboot && trace_env && trace_env[0] != '\0') {
        mark_already_logged_rules_locked(trace_env);
    }
    advance_clocks_locked(init_sim_ns);
    publish_clock_snap_locked();

    (void)pthread_atfork(simfaults_atfork_prepare, simfaults_atfork_parent, simfaults_atfork_child);

    tls_in_shim--;
    simfaults_cancel_restore(old_cancel);
}

static inline void simfaults_ensure_init(void) {
    if (tls_in_shim > 0) return;
    pthread_once(&init_once, simfaults_init_impl);
}

__attribute__((constructor)) static void simfaults_ctor(void) {
    simfaults_ensure_init();
}

__attribute__((destructor)) static void simfaults_dtor(void) {
    if (tls_in_shim > 0) return;
    if (simfaults.trace_fd < 0 || simfaults.is_fork_child) return;
    tls_in_shim++;
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    emit_fd_epoll_summary_now(now_sim);
    tls_in_shim--;
}

/* --------------------------------------------------------------------------
 * Virtual clock query & wait-slicing helpers
 * -------------------------------------------------------------------------- */

static int64_t read_virtual_realtime_ns(void) {
    return simfaults_read_clock_no_pause(SIMFAULTS_QUERY_REALTIME);
}

static int64_t read_virtual_monotonic_ns(bool is_boottime) {
    return simfaults_read_clock_no_pause(is_boottime ? SIMFAULTS_QUERY_BOOTTIME : SIMFAULTS_QUERY_MONOTONIC);
}

/* Computes the maximum real-time wait slice (ns) before the next pause transition,
 * monotonic clock rate change, live poll slice, or target virtual monotonic deadline.
 * Returns -1 when caller asked for an infinite wait and no capping is needed. */
static int64_t compute_wait_slice_ns(bool infinite, int64_t target_v_mono_ns, bool *expired_out) {
    *expired_out = false;
    simfaults_state_lock();
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    reload_live_locked(now_sim, false);
    advance_clocks_locked(now_sim);
    publish_clock_snap_locked();

    int64_t next_pause = next_pause_start_after_locked(now_sim);
    int64_t pause_delta = (next_pause < INT64_MAX) ? (next_pause - now_sim) : INT64_MAX;
    int64_t next_part = find_next_partition_transition_after_locked(now_sim);
    int64_t part_delta = (next_part < INT64_MAX) ? (next_part - now_sim) : INT64_MAX;

    if (infinite) {
        int64_t slice = pause_delta;
        if (part_delta < slice) slice = part_delta;
        if (simfaults.live_enabled && slice > SIMFAULTS_LIVE_POLL_SLICE_NS) {
            slice = SIMFAULTS_LIVE_POLL_SLICE_NS;
        }
        simfaults_state_unlock();
        return (slice < INT64_MAX) ? slice : -1;
    }

    int64_t rem_v = target_v_mono_ns - simfaults.v_mono_ns;
    if (rem_v <= 0) {
        simfaults_state_unlock();
        *expired_out = true;
        return 0;
    }

    int64_t next_bp = find_next_clock_breakpoint_locked(now_sim, INT64_MAX);
    int64_t bp_delta = (next_bp < INT64_MAX) ? (next_bp - now_sim) : INT64_MAX;

    int64_t real_needed = INT64_MAX;
    if (!is_mono_frozen_locked(now_sim)) {
        int64_t ppm = active_skew_ppm_locked(now_sim, SIMFAULTS_CLOCK_MONOTONIC);
        int64_t denom = 1000000LL + ppm;
        if (denom <= 0) denom = 1;
        __int128 scaled = ((__int128)rem_v * 1000000LL + denom - 1) / denom;
        real_needed = (scaled > INT64_MAX) ? INT64_MAX : (int64_t)scaled;
    }

    int64_t slice = real_needed;
    if (pause_delta < slice) slice = pause_delta;
    if (part_delta < slice) slice = part_delta;
    if (bp_delta < slice) slice = bp_delta;
    if (simfaults.live_enabled && slice > SIMFAULTS_LIVE_POLL_SLICE_NS) {
        slice = SIMFAULTS_LIVE_POLL_SLICE_NS;
    }
    if (slice <= 0) slice = 1;
    simfaults_state_unlock();
    return slice;
}

static int slice_ns_to_poll_ms(int64_t slice_ns) {
    if (slice_ns < 0) return -1;
    if (slice_ns == 0) return 0;
    int64_t ms = (slice_ns + SIMFAULTS_NS_PER_MS - 1) / SIMFAULTS_NS_PER_MS;
    if (ms > INT_MAX) ms = INT_MAX;
    return (int)ms;
}

/* --------------------------------------------------------------------------
 * Interposed clock syscalls & wrappers
 * -------------------------------------------------------------------------- */

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.clock_gettime_f(clk_id, tp);
    if (ptr_is_null(tp)) {
        errno = EFAULT;
        return -1;
    }

    tls_in_shim++;
    int rc = 0;
    if (is_realtime_clock(clk_id)) {
        *tp = ns_to_ts(simfaults_pause_and_read_clock(SIMFAULTS_QUERY_REALTIME));
    } else if (is_monotonic_clock(clk_id)) {
        enum simfaultsClockQuery q = is_boottime_clock(clk_id) ? SIMFAULTS_QUERY_BOOTTIME : SIMFAULTS_QUERY_MONOTONIC;
        *tp = ns_to_ts(simfaults_pause_and_read_clock(q));
    } else {
        simfaults_maybe_pause();
        rc = simfaults.syms.clock_gettime_f(clk_id, tp);
    }
    tls_in_shim--;
    return rc;
}

int gettimeofday(struct timeval *tv, void *tz) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.gettimeofday_f(tv, tz);

    tls_in_shim++;
    if (!ptr_is_null(tv)) {
        *tv = ns_to_tv(simfaults_pause_and_read_clock(SIMFAULTS_QUERY_REALTIME));
    } else {
        simfaults_maybe_pause();
    }
    if (tz) memset(tz, 0, sizeof(struct timezone));
    tls_in_shim--;
    return 0;
}

time_t time(time_t *tloc) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.time_f(tloc);

    tls_in_shim++;
    struct timespec ts = ns_to_ts(simfaults_pause_and_read_clock(SIMFAULTS_QUERY_REALTIME));
    if (tloc) *tloc = ts.tv_sec;
    tls_in_shim--;
    return ts.tv_sec;
}

int timespec_get(struct timespec *ts, int base) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) {
        if (simfaults.syms.timespec_get_f) return simfaults.syms.timespec_get_f(ts, base);
        if (base == TIME_UTC && !ptr_is_null(ts) && simfaults.syms.clock_gettime_f(CLOCK_REALTIME, ts) == 0) return TIME_UTC;
        return 0;
    }
    if (base != TIME_UTC) {
        if (simfaults.syms.timespec_get_f) return simfaults.syms.timespec_get_f(ts, base);
        return 0;
    }
    if (ptr_is_null(ts)) return 0;

    tls_in_shim++;
    *ts = ns_to_ts(simfaults_pause_and_read_clock(SIMFAULTS_QUERY_REALTIME));
    tls_in_shim--;
    return TIME_UTC;
}

long syscall(long number, ...) {
    simfaults_ensure_init();
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);

    if (tls_in_shim > 0) {
        if (!simfaults.syms.syscall_f) {
            simfaults.syms.syscall_f = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
        }
        return simfaults.syms.syscall_f(number, a1, a2, a3, a4, a5, a6);
    }

#ifdef SYS_clock_gettime
    if (number == SYS_clock_gettime) {
        return (long)clock_gettime((clockid_t)a1, (struct timespec *)a2);
    }
#endif
#ifdef SYS_gettimeofday
    if (number == SYS_gettimeofday) {
        return (long)gettimeofday((struct timeval *)a1, (void *)a2);
    }
#endif
#ifdef SYS_time
    if (number == SYS_time) {
        return (long)time((time_t *)a1);
    }
#endif
    return simfaults.syms.syscall_f(number, a1, a2, a3, a4, a5, a6);
}

/* --------------------------------------------------------------------------
 * Interposed sleep & I/O multiplexing syscalls (pause entry + timeout capping)
 * -------------------------------------------------------------------------- */

static int simfaults_sleep_common(clockid_t clockid, int flags, const struct timespec *req, struct timespec *rem) {
    if (!req || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= SIMFAULTS_NS_PER_SEC) {
        return EINVAL;
    }
    bool is_rt = is_realtime_clock(clockid);
    bool is_mono = is_monotonic_clock(clockid);
    if (!is_rt && !is_mono) {
        return simfaults.syms.clock_nanosleep_f(clockid, flags, req, rem);
    }
    bool is_boot = is_boottime_clock(clockid);
    bool is_abs = (flags & TIMER_ABSTIME) != 0;

    simfaults_maybe_pause();

    /* Fixed realtime pinning: translate TIMER_ABSTIME against fixed_rt_ns into real delta. */
    if (is_rt && simfaults.fixed_rt_enabled && is_abs) {
        int64_t target_ns = ts_to_ns(req);
        int64_t delta_ns = target_ns - simfaults.fixed_rt_ns;
        if (delta_ns <= 0) return 0;
        int64_t real_target = raw_clock_ns(CLOCK_REALTIME) + delta_ns;
        struct timespec real_ts = ns_to_ts(real_target);
        return simfaults.syms.clock_nanosleep_f(CLOCK_REALTIME, TIMER_ABSTIME, &real_ts, NULL);
    }

    int64_t target_v_ns = 0;
    if (is_abs) {
        target_v_ns = ts_to_ns(req);
    } else {
        int64_t now_v = is_rt ? read_virtual_realtime_ns() : read_virtual_monotonic_ns(is_boot);
        target_v_ns = now_v + ts_to_ns(req);
    }

    for (;;) {
        simfaults_maybe_pause();

        simfaults_state_lock();
        int64_t now_raw_mono = raw_clock_ns(CLOCK_MONOTONIC);
        int64_t now_sim = now_raw_mono - simfaults.origin_ns;
        reload_live_locked(now_sim, false);
        advance_clocks_locked(now_sim);
        publish_clock_snap_locked();

        int64_t now_v = is_rt ? simfaults.v_rt_ns : (simfaults.v_mono_ns + (is_boot ? simfaults.init_boottime_offset_ns : 0));
        int64_t rem_v = target_v_ns - now_v;
        if (rem_v <= 0) {
            simfaults_state_unlock();
            return 0;
        }

        int64_t next_pause = next_pause_start_after_locked(now_sim);
        int64_t pause_delta = (next_pause < INT64_MAX) ? (next_pause - now_sim) : INT64_MAX;
        int64_t next_bp = find_next_clock_breakpoint_locked(now_sim, INT64_MAX);
        int64_t bp_delta = (next_bp < INT64_MAX) ? (next_bp - now_sim) : INT64_MAX;

        int64_t real_needed = INT64_MAX;
        if (is_rt || !is_mono_frozen_locked(now_sim)) {
            SimfaultsClockTarget ctarget = is_rt ? SIMFAULTS_CLOCK_REALTIME : SIMFAULTS_CLOCK_MONOTONIC;
            int64_t ppm = active_skew_ppm_locked(now_sim, ctarget);
            int64_t denom = 1000000LL + ppm;
            if (denom <= 0) denom = 1;
            __int128 scaled = ((__int128)rem_v * 1000000LL + denom - 1) / denom;
            real_needed = (scaled > INT64_MAX) ? INT64_MAX : (int64_t)scaled;
        }

        int64_t slice = real_needed;
        if (pause_delta < slice) slice = pause_delta;
        if (bp_delta < slice) slice = bp_delta;
        if (simfaults.live_enabled && slice > SIMFAULTS_LIVE_POLL_SLICE_NS) {
            slice = SIMFAULTS_LIVE_POLL_SLICE_NS;
        }
        if (slice <= 0) slice = 1;
        int64_t wake_abs = now_raw_mono + slice;
        simfaults_state_unlock();

        struct timespec wake_ts = ns_to_ts(wake_abs);
        int rc = simfaults.syms.clock_nanosleep_f(CLOCK_MONOTONIC, TIMER_ABSTIME, &wake_ts, NULL);
        if (rc != 0) {
            if (rc == EINTR && !is_abs && rem) {
                int64_t cur_v = is_rt ? read_virtual_realtime_ns() : read_virtual_monotonic_ns(is_boot);
                int64_t left = target_v_ns - cur_v;
                *rem = ns_to_ts(left > 0 ? left : 0);
            }
            return rc;
        }
    }
}

int clock_nanosleep(clockid_t clockid, int flags, const struct timespec *req, struct timespec *rem) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.clock_nanosleep_f(clockid, flags, req, rem);

    tls_in_shim++;
    int rc = simfaults_sleep_common(clockid, flags, req, rem);
    tls_in_shim--;
    return rc;
}

int nanosleep(const struct timespec *req, struct timespec *rem) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.nanosleep_f(req, rem);

    tls_in_shim++;
    int rc = simfaults_sleep_common(CLOCK_MONOTONIC, 0, req, rem);
    tls_in_shim--;
    if (rc != 0) {
        errno = rc;
        return -1;
    }
    return 0;
}

int usleep(useconds_t usec) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.usleep_f(usec);

    struct timespec req;
    req.tv_sec = (time_t)(usec / 1000000u);
    req.tv_nsec = (long)((usec % 1000000u) * 1000u);
    tls_in_shim++;
    int rc = simfaults_sleep_common(CLOCK_MONOTONIC, 0, &req, NULL);
    tls_in_shim--;
    if (rc != 0) {
        errno = rc;
        return -1;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Directional & port-selective socket partition engine
 * -------------------------------------------------------------------------- */

static inline bool simfaults_is_inet_fd_fast(int fd) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS) return false;
    return atomic_load_explicit(&g_fd_is_inet[fd], memory_order_acquire) != 0;
}

static bool extract_ipv4_port(const struct sockaddr *sa, socklen_t salen, uint32_t *ip_out, uint16_t *port_out) {
    if (!sa || !ip_out || !port_out) return false;
    if (sa->sa_family == AF_INET && salen >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin;
        memcpy(&sin, sa, sizeof(sin));
        *ip_out = sin.sin_addr.s_addr;
        *port_out = ntohs(sin.sin_port);
        return true;
    }
    if (sa->sa_family == AF_INET6 && salen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        memcpy(&sin6, sa, sizeof(sin6));
        if (IN6_IS_ADDR_V4MAPPED(&sin6.sin6_addr)) {
            uint32_t ip4 = 0;
            memcpy(&ip4, &sin6.sin6_addr.s6_addr[12], sizeof(ip4));
            *ip_out = ip4;
            *port_out = ntohs(sin6.sin6_port);
            return true;
        }
    }
    return false;
}

static bool ip_in_node_map(uint32_t ip_net) {
    for (size_t i = 0; i < simfaults.node_map.count; i++) {
        if (simfaults.node_map.entries[i].ipv4_net == ip_net) return true;
    }
    return false;
}

static bool is_ip_exempt(uint32_t ip_net) {
    if (ip_net == 0) return true;
    for (size_t i = 0; i < simfaults.exempt_ip_count; i++) {
        if (simfaults.exempt_ips[i] == ip_net) return true;
    }
    /* Loopback 127.0.0.0/8 is unconditionally exempt unless explicitly mapped
     * in SIMFAULTS_NODE_MAP (enabling standalone native Linux partition tests). */
    if ((ntohl(ip_net) & 0xFF000000u) == 0x7F000000u && !ip_in_node_map(ip_net)) {
        return true;
    }
    return false;
}

static bool port_matches_rule(uint16_t self_rule_port, uint16_t peer_rule_port, uint16_t local_port, uint16_t peer_port) {
    if (self_rule_port == 0 && peer_rule_port == 0) return true;
    if (self_rule_port != 0 && peer_rule_port != 0) {
        return local_port == self_rule_port && peer_port == peer_rule_port;
    }
    uint16_t target_port = (self_rule_port != 0) ? self_rule_port : peer_rule_port;
    return local_port == target_port || peer_port == target_port;
}

static void fd_epoll_inc_locked(int fd) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS) return;
    if (simfaults.fds[fd].epoll_refcount == 0) {
        simfaults.epoll_registered_fds++;
        atomic_store_explicit(&g_fd_in_epoll[fd], 1u, memory_order_release);
    }
    if (simfaults.fds[fd].epoll_refcount < UINT16_MAX) {
        simfaults.fds[fd].epoll_refcount++;
    }
}

static void fd_epoll_dec_locked(int fd) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS || simfaults.fds[fd].epoll_refcount == 0) return;
    simfaults.fds[fd].epoll_refcount--;
    if (simfaults.fds[fd].epoll_refcount == 0) {
        if (simfaults.epoll_registered_fds > 0) simfaults.epoll_registered_fds--;
        atomic_store_explicit(&g_fd_in_epoll[fd], 0u, memory_order_release);
    }
}

static void fd_clear_locked(int fd, bool count_close) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS) return;
    if (simfaults.fds[fd].is_accepted_tcp) {
        if (simfaults.open_accepted_tcp_fds > 0) simfaults.open_accepted_tcp_fds--;
        if (count_close) simfaults.total_closes++;
    }
    if (simfaults.fds[fd].is_connect_tcp) {
        if (simfaults.open_connect_tcp_fds > 0) simfaults.open_connect_tcp_fds--;
    }
    if (simfaults.fds[fd].epoll_refcount > 0) {
        if (simfaults.epoll_registered_fds > 0) simfaults.epoll_registered_fds--;
    }
    memset(&simfaults.fds[fd], 0, sizeof(simfaults.fds[fd]));
    atomic_store_explicit(&g_fd_is_inet[fd], 0u, memory_order_release);
    atomic_store_explicit(&g_fd_is_tcp_io[fd], 0u, memory_order_release);
    atomic_store_explicit(&g_fd_in_epoll[fd], 0u, memory_order_release);
}

static void epoll_unregister_epfd_locked(int epfd) {
    if (epfd >= 0 && epfd < SIMFAULTS_MAX_FDS) {
        atomic_store_explicit(&g_fd_is_epoll[epfd], 0u, memory_order_release);
    }
    for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
        if (simfaults.epolls[i].active && simfaults.epolls[i].epfd == epfd) {
            for (size_t j = 0; j < simfaults.epolls[i].count; j++) {
                fd_epoll_dec_locked(simfaults.epolls[i].watches[j].fd);
            }
            if (!simfaults.is_fork_child) {
                free(simfaults.epolls[i].watches);
            }
            simfaults.epolls[i].watches = NULL;
            simfaults.epolls[i].count = 0;
            simfaults.epolls[i].cap = 0;
            simfaults.epolls[i].active = false;
            simfaults.epolls[i].epfd = -1;
            return;
        }
    }
}

static void epoll_remove_fd_from_all_locked(int fd) {
    for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
        struct simfaultsEpollInstance *inst = &simfaults.epolls[i];
        if (!inst->active) continue;
        for (size_t j = 0; j < inst->count; j++) {
            if (inst->watches[j].fd == fd) {
                inst->watches[j] = inst->watches[inst->count - 1];
                inst->count--;
                fd_epoll_dec_locked(fd);
                break;
            }
        }
    }
}

static void fd_forget(int fd) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS) return;
    if (atomic_load_explicit(&g_fd_is_inet[fd], memory_order_acquire) == 0 &&
        atomic_load_explicit(&g_fd_is_epoll[fd], memory_order_acquire) == 0 &&
        atomic_load_explicit(&g_fd_in_epoll[fd], memory_order_acquire) == 0 &&
        atomic_load_explicit(&g_fd_is_tcp_io[fd], memory_order_acquire) == 0) {
        return;
    }
    pthread_mutex_lock(&simfaults.fd_lock);
    epoll_remove_fd_from_all_locked(fd);
    epoll_unregister_epfd_locked(fd);
    fd_clear_locked(fd, false);
    pthread_mutex_unlock(&simfaults.fd_lock);
}

static void fd_on_close(int fd) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS) return;
    if (atomic_load_explicit(&g_fd_is_inet[fd], memory_order_acquire) == 0 &&
        atomic_load_explicit(&g_fd_is_epoll[fd], memory_order_acquire) == 0 &&
        atomic_load_explicit(&g_fd_in_epoll[fd], memory_order_acquire) == 0 &&
        atomic_load_explicit(&g_fd_is_tcp_io[fd], memory_order_acquire) == 0) {
        return;
    }
    bool closed_while_in_epoll = false;
    pthread_mutex_lock(&simfaults.fd_lock);
    if (!simfaults.is_fork_child && simfaults.fds[fd].epoll_refcount > 0 && !simfaults.fds[fd].is_listener) {
        closed_while_in_epoll = true;
        simfaults.close_while_in_epoll_count++;
    }
    epoll_remove_fd_from_all_locked(fd);
    epoll_unregister_epfd_locked(fd);
    fd_clear_locked(fd, true);
    pthread_mutex_unlock(&simfaults.fd_lock);

    if (closed_while_in_epoll) {
        int saved = errno;
        int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
        trace_emit_fd_close_while_in_epoll(now_sim, fd);
        errno = saved;
    }
}

static void fd_mark_inet(int fd, bool nonblocking, bool is_tcp_sock) {
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS) return;
    pthread_mutex_lock(&simfaults.fd_lock);
    epoll_remove_fd_from_all_locked(fd);
    epoll_unregister_epfd_locked(fd);
    fd_clear_locked(fd, false);
    simfaults.fds[fd].is_inet_sock = true;
    simfaults.fds[fd].is_tcp_sock = is_tcp_sock;
    simfaults.fds[fd].nonblocking = nonblocking;
    atomic_store_explicit(&g_fd_is_inet[fd], 1u, memory_order_release);
    pthread_mutex_unlock(&simfaults.fd_lock);
}

static void fd_dup_copy(int oldfd, int newfd) {
    if (newfd < 0 || newfd >= SIMFAULTS_MAX_FDS) return;
    pthread_mutex_lock(&simfaults.fd_lock);
    epoll_remove_fd_from_all_locked(newfd);
    epoll_unregister_epfd_locked(newfd);
    fd_clear_locked(newfd, false);
    if (oldfd >= 0 && oldfd < SIMFAULTS_MAX_FDS) {
        struct simfaultsFdInfo copy = simfaults.fds[oldfd];
        copy.is_accepted_tcp = false;
        copy.is_connect_tcp = false;
        copy.epoll_refcount = 0;
        simfaults.fds[newfd] = copy;
        atomic_store_explicit(&g_fd_is_inet[newfd], copy.is_inet_sock ? 1u : 0u, memory_order_release);
    }
    pthread_mutex_unlock(&simfaults.fd_lock);
}

static void fd_refresh_endpoints(int fd, struct simfaultsFdInfo *snap_out) {
    memset(snap_out, 0, sizeof(*snap_out));
    if (!simfaults_is_inet_fd_fast(fd)) return;

    pthread_mutex_lock(&simfaults.fd_lock);
    *snap_out = simfaults.fds[fd];
    pthread_mutex_unlock(&simfaults.fd_lock);

    if (!snap_out->is_inet_sock) return;

    bool updated = false;
    if (!snap_out->has_peer && !snap_out->connect_blackholed && simfaults.syms.getpeername_f) {
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        if (simfaults.syms.getpeername_f(fd, (struct sockaddr *)&ss, &slen) == 0) {
            uint32_t ip = 0;
            uint16_t port = 0;
            if (extract_ipv4_port((const struct sockaddr *)&ss, slen, &ip, &port)) {
                snap_out->peer_ipv4_net = ip;
                snap_out->peer_port = port;
                snap_out->has_peer = true;
                updated = true;
            }
        }
    }
    if (!snap_out->has_local && simfaults.syms.getsockname_f) {
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        if (simfaults.syms.getsockname_f(fd, (struct sockaddr *)&ss, &slen) == 0) {
            uint32_t ip = 0;
            uint16_t port = 0;
            if (extract_ipv4_port((const struct sockaddr *)&ss, slen, &ip, &port)) {
                snap_out->local_ipv4_net = ip;
                snap_out->local_port = port;
                snap_out->has_local = true;
                updated = true;
            }
        }
    }
    if (updated) {
        pthread_mutex_lock(&simfaults.fd_lock);
        if (simfaults.fds[fd].is_inet_sock) {
            if (snap_out->has_peer && !simfaults.fds[fd].has_peer) {
                simfaults.fds[fd].peer_ipv4_net = snap_out->peer_ipv4_net;
                simfaults.fds[fd].peer_port = snap_out->peer_port;
                simfaults.fds[fd].has_peer = true;
            }
            if (snap_out->has_local && !simfaults.fds[fd].has_local) {
                simfaults.fds[fd].local_ipv4_net = snap_out->local_ipv4_net;
                simfaults.fds[fd].local_port = snap_out->local_port;
                simfaults.fds[fd].has_local = true;
            }
        }
        pthread_mutex_unlock(&simfaults.fd_lock);
    }
}

static struct simfaultsBlockState query_peer_block_state(uint32_t local_ip, uint16_t local_port, uint32_t peer_ip, uint16_t peer_port) {
    struct simfaultsBlockState st;
    memset(&st, 0, sizeof(st));
    st.in_mode = SIMFAULTS_PART_BLACKHOLE;
    st.out_mode = SIMFAULTS_PART_BLACKHOLE;

    if (is_ip_exempt(peer_ip)) return st;
    if (!simfaults.live_enabled && atomic_load_explicit(&g_partition_rule_count, memory_order_acquire) == 0) {
        return st;
    }

    int64_t fast_now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    struct simfaultsClockSnapPlain snap;
    if (try_read_clock_snap(&snap) &&
        (snap.flags & SIMFAULTS_SNAP_HAS_PARTITION) == 0u &&
        fast_now_sim < snap.next_live_poll_sim_ns) {
        return st;
    }

    uint32_t self_ip = simfaults.has_self_ipv4 ? simfaults.self_ipv4_net : local_ip;

    simfaults_state_lock();
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    reload_live_locked(now_sim, false);
    advance_clocks_locked(now_sim);
    publish_clock_snap_locked();

    for (size_t i = 0; i < simfaults.rule_count; i++) {
        const struct simfaultsRuleEntry *e = &simfaults.rules[i];
        if (e->rule.kind != SIMFAULTS_RULE_PARTITION) continue;
        int64_t s_ns = (int64_t)e->rule.u.partition.start_ms * SIMFAULTS_NS_PER_MS;
        int64_t eff_end = partition_effective_end_ns_locked(i);
        if (now_sim < s_ns || now_sim >= eff_end) continue;

        uint16_t src_p = e->rule.u.partition.src.port;
        uint16_t dst_p = e->rule.u.partition.dst.port;
        SimfaultsPartitionDir dir = e->rule.u.partition.direction;
        SimfaultsPartitionMode mode = e->rule.u.partition.mode;

        bool fwd_ip = (e->src_wild || e->src_ip_net == self_ip) && (e->dst_wild || e->dst_ip_net == peer_ip);
        if (fwd_ip && port_matches_rule(src_p, dst_p, local_port, peer_port)) {
            st.block_out = true;
            if (mode == SIMFAULTS_PART_REJECT_ECONNRESET) st.out_mode = SIMFAULTS_PART_REJECT_ECONNRESET;
            if (dir == SIMFAULTS_PART_SYMMETRIC) {
                st.block_in = true;
                if (mode == SIMFAULTS_PART_REJECT_ECONNRESET) st.in_mode = SIMFAULTS_PART_REJECT_ECONNRESET;
            }
        }

        bool rev_ip = (e->dst_wild || e->dst_ip_net == self_ip) && (e->src_wild || e->src_ip_net == peer_ip);
        if (rev_ip && port_matches_rule(dst_p, src_p, local_port, peer_port)) {
            st.block_in = true;
            if (mode == SIMFAULTS_PART_REJECT_ECONNRESET) st.in_mode = SIMFAULTS_PART_REJECT_ECONNRESET;
            if (dir == SIMFAULTS_PART_SYMMETRIC) {
                st.block_out = true;
                if (mode == SIMFAULTS_PART_REJECT_ECONNRESET) st.out_mode = SIMFAULTS_PART_REJECT_ECONNRESET;
            }
        }
    }
    simfaults_state_unlock();
    return st;
}

static struct simfaultsBlockState query_fd_block_state(int fd, struct simfaultsFdInfo *snap_out) {
    struct simfaultsFdInfo local_snap;
    struct simfaultsFdInfo *snap = snap_out ? snap_out : &local_snap;
    fd_refresh_endpoints(fd, snap);

    struct simfaultsBlockState empty;
    memset(&empty, 0, sizeof(empty));
    empty.in_mode = SIMFAULTS_PART_BLACKHOLE;
    empty.out_mode = SIMFAULTS_PART_BLACKHOLE;
    if (!snap->is_inet_sock || !snap->has_peer) return empty;
    return query_peer_block_state(snap->local_ipv4_net, snap->local_port, snap->peer_ipv4_net, snap->peer_port);
}

/* Attempts to complete a previously blackholed non-blocking connect() once outbound heals. */
static void maybe_complete_blackholed_connect(int fd, const struct simfaultsFdInfo *snap, const struct simfaultsBlockState *st) {
    if (!snap->connect_blackholed || st->block_out) return;
    struct sockaddr_storage addr;
    socklen_t addrlen = 0;
    bool should_connect = false;

    pthread_mutex_lock(&simfaults.fd_lock);
    if (fd >= 0 && fd < SIMFAULTS_MAX_FDS && simfaults.fds[fd].connect_blackholed) {
        addr = simfaults.fds[fd].saved_peer_addr;
        addrlen = simfaults.fds[fd].saved_peer_len;
        simfaults.fds[fd].connect_blackholed = false;
        should_connect = true;
    }
    pthread_mutex_unlock(&simfaults.fd_lock);

    if (should_connect && simfaults.syms.connect_f) {
        int saved_errno = errno;
        int old_cancel = simfaults_cancel_disable();
        (void)simfaults.syms.connect_f(fd, (const struct sockaddr *)&addr, addrlen);
        simfaults_cancel_restore(old_cancel);
        errno = saved_errno;
    }
}

/* Sleeps in slices for a blocking Blackhole'd socket operation until the partition heals,
 * switches to RejectEconnreset, or SO_RCVTIMEO / SO_SNDTIMEO expires.
 * Returns 0 if healed (caller should proceed with real syscall), or -1 with errno set. */
static int wait_blackhole_or_timeout(int fd,
                                     bool is_outbound,
                                     bool is_connect,
                                     uint32_t local_ip,
                                     uint16_t local_port,
                                     uint32_t peer_ip,
                                     uint16_t peer_port) {
    struct timeval tv = {0, 0};
    socklen_t tvlen = (socklen_t)sizeof(tv);
    if (simfaults.syms.getsockopt_f) {
        int opt = is_outbound ? SO_SNDTIMEO : SO_RCVTIMEO;
        int saved = errno;
        if (simfaults.syms.getsockopt_f(fd, SOL_SOCKET, opt, &tv, &tvlen) != 0) {
            tv.tv_sec = 0;
            tv.tv_usec = 0;
        }
        errno = saved;
    }

    bool infinite = (tv.tv_sec <= 0 && tv.tv_usec <= 0);
    int64_t target_v_mono = 0;
    if (!infinite) {
        int64_t tmo_ns = (int64_t)tv.tv_sec * SIMFAULTS_NS_PER_SEC + (int64_t)tv.tv_usec * SIMFAULTS_NS_PER_US;
        target_v_mono = read_virtual_monotonic_ns(false) + tmo_ns;
    }

    for (;;) {
        simfaults_maybe_pause();
        struct simfaultsBlockState st = query_peer_block_state(local_ip, local_port, peer_ip, peer_port);
        bool blocked = is_outbound ? st.block_out : st.block_in;
        SimfaultsPartitionMode mode = is_outbound ? st.out_mode : st.in_mode;
        if (!blocked) return 0;
        if (mode == SIMFAULTS_PART_REJECT_ECONNRESET) {
            errno = ECONNRESET;
            return -1;
        }

        bool expired = false;
        int64_t slice_ns = compute_wait_slice_ns(infinite, target_v_mono, &expired);
        if (expired) {
            errno = is_connect ? ETIMEDOUT : EAGAIN;
            return -1;
        }
        if (slice_ns < 0) slice_ns = SIMFAULTS_LIVE_POLL_SLICE_NS;
        int64_t wake_abs = raw_clock_ns(CLOCK_MONOTONIC) + slice_ns;
        struct timespec wake_ts = ns_to_ts(wake_abs);
        int rc = simfaults.syms.clock_nanosleep_f(CLOCK_MONOTONIC, TIMER_ABSTIME, &wake_ts, NULL);
        if (rc == EINTR) {
            errno = EINTR;
            return -1;
        }
    }
}

static void epoll_register_epfd(int epfd) {
    if (epfd < 0 || epfd >= SIMFAULTS_MAX_FDS) return;
    pthread_mutex_lock(&simfaults.fd_lock);
    epoll_remove_fd_from_all_locked(epfd);
    epoll_unregister_epfd_locked(epfd);
    fd_clear_locked(epfd, false);
    for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
        if (!simfaults.epolls[i].active) {
            simfaults.epolls[i].active = true;
            simfaults.epolls[i].epfd = epfd;
            simfaults.epolls[i].watches = NULL;
            simfaults.epolls[i].count = 0;
            simfaults.epolls[i].cap = 0;
            atomic_store_explicit(&g_fd_is_epoll[epfd], 1u, memory_order_release);
            break;
        }
    }
    pthread_mutex_unlock(&simfaults.fd_lock);
}

static struct simfaultsEpollInstance *epoll_find_or_create_locked(int epfd) {
    struct simfaultsEpollInstance *free_slot = NULL;
    for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
        if (simfaults.epolls[i].active && simfaults.epolls[i].epfd == epfd) {
            return &simfaults.epolls[i];
        }
        if (!simfaults.epolls[i].active && !free_slot) {
            free_slot = &simfaults.epolls[i];
        }
    }
    if (free_slot) {
        free_slot->active = true;
        free_slot->epfd = epfd;
        free_slot->watches = NULL;
        free_slot->count = 0;
        free_slot->cap = 0;
        if (epfd >= 0 && epfd < SIMFAULTS_MAX_FDS) {
            atomic_store_explicit(&g_fd_is_epoll[epfd], 1u, memory_order_release);
        }
    }
    return free_slot;
}

static uint32_t compute_masked_epoll_events(uint32_t user_events, const struct simfaultsBlockState *st) {
    uint32_t masked = user_events;
    if (st->block_in && st->in_mode == SIMFAULTS_PART_BLACKHOLE) {
        masked &= ~(uint32_t)(EPOLLIN | EPOLLPRI | EPOLLRDHUP);
    }
    if (st->block_out && st->out_mode == SIMFAULTS_PART_BLACKHOLE) {
        masked &= ~(uint32_t)(EPOLLOUT);
    }
    return masked;
}

/* Synchronizes kernel epoll masks for all INET sockets registered on `epfd` against
 * currently active partition rules, and returns count of synthesized RejectEconnreset
 * events written directly into `events[0..maxevents)`. */
static int sync_epoll_masks_and_resets(int epfd, struct epoll_event *events, int maxevents) {
    if (!simfaults.live_enabled && atomic_load_explicit(&g_partition_rule_count, memory_order_acquire) == 0) {
        return 0;
    }

    struct simfaultsEpollWatch stack_snap[64];
    struct simfaultsEpollWatch *snap = stack_snap;
    size_t count = 0;

    pthread_mutex_lock(&simfaults.fd_lock);
    struct simfaultsEpollInstance *inst = NULL;
    for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
        if (simfaults.epolls[i].active && simfaults.epolls[i].epfd == epfd) {
            inst = &simfaults.epolls[i];
            break;
        }
    }
    if (inst && inst->count > 0) {
        count = inst->count;
        if (count > 64) {
            snap = (struct simfaultsEpollWatch *)malloc(count * sizeof(*snap));
            if (!snap) count = 0;
        }
        if (count > 0) {
            memcpy(snap, inst->watches, count * sizeof(*snap));
        }
    }
    pthread_mutex_unlock(&simfaults.fd_lock);

    if (count == 0) {
        if (snap != stack_snap) free(snap);
        return 0;
    }

    int synth = 0;
    for (size_t i = 0; i < count; i++) {
        int wfd = snap[i].fd;
        if (!simfaults_is_inet_fd_fast(wfd)) continue;

        struct simfaultsFdInfo fdi;
        struct simfaultsBlockState st = query_fd_block_state(wfd, &fdi);
        maybe_complete_blackholed_connect(wfd, &fdi, &st);

        bool reset_in = st.block_in && st.in_mode == SIMFAULTS_PART_REJECT_ECONNRESET &&
                        (snap[i].user_events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)) != 0;
        bool reset_out = st.block_out && st.out_mode == SIMFAULTS_PART_REJECT_ECONNRESET &&
                         (snap[i].user_events & EPOLLOUT) != 0;
        if ((reset_in || reset_out) && events && synth < maxevents) {
            events[synth].events = EPOLLERR | EPOLLHUP;
            events[synth].data = snap[i].user_data;
            synth++;
        }

        uint32_t desired = compute_masked_epoll_events(snap[i].user_events, &st);
        if (desired != snap[i].kernel_events && simfaults.syms.epoll_ctl_f) {
            struct epoll_event mod;
            mod.events = desired;
            mod.data = snap[i].user_data;
            int saved = errno;
            if (simfaults.syms.epoll_ctl_f(epfd, EPOLL_CTL_MOD, wfd, &mod) == 0) {
                pthread_mutex_lock(&simfaults.fd_lock);
                for (size_t k = 0; k < SIMFAULTS_MAX_EPOLL_INSTANCES; k++) {
                    if (simfaults.epolls[k].active && simfaults.epolls[k].epfd == epfd) {
                        for (size_t j = 0; j < simfaults.epolls[k].count; j++) {
                            if (simfaults.epolls[k].watches[j].fd == wfd) {
                                simfaults.epolls[k].watches[j].kernel_events = desired;
                                break;
                            }
                        }
                        break;
                    }
                }
                pthread_mutex_unlock(&simfaults.fd_lock);
            }
            errno = saved;
        }
    }

    if (snap != stack_snap) free(snap);
    return synth;
}

static int simfaults_epoll_wait_common(int epfd,
                                       struct epoll_event *events,
                                       int maxevents,
                                       int timeout,
                                       bool has_sigmask,
                                       const sigset_t *sigmask) {
    simfaults_maybe_pause();
    if (timeout == 0) {
        int synth = sync_epoll_masks_and_resets(epfd, events, maxevents);
        if (synth > 0) return synth;
        return has_sigmask ? simfaults.syms.epoll_pwait_f(epfd, events, maxevents, 0, sigmask)
                           : simfaults.syms.epoll_wait_f(epfd, events, maxevents, 0);
    }

    bool infinite = (timeout < 0);
    int64_t target_v_mono = infinite ? 0 : (read_virtual_monotonic_ns(false) + (int64_t)timeout * SIMFAULTS_NS_PER_MS);

    for (;;) {
        simfaults_maybe_pause();
        int synth = sync_epoll_masks_and_resets(epfd, events, maxevents);
        if (synth > 0) return synth;

        bool expired = false;
        int64_t slice_ns = compute_wait_slice_ns(infinite, target_v_mono, &expired);
        if (expired) return 0;
        int slice_ms = slice_ns_to_poll_ms(slice_ns);
        int ret = has_sigmask ? simfaults.syms.epoll_pwait_f(epfd, events, maxevents, slice_ms, sigmask)
                              : simfaults.syms.epoll_wait_f(epfd, events, maxevents, slice_ms);
        if (ret != 0 || slice_ms < 0) return ret;
    }
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.epoll_ctl_f(epfd, op, fd, event);

    tls_in_shim++;
    struct epoll_event eff_ev;
    struct epoll_event *pass_ev = event;
    uint32_t user_events = event ? event->events : 0u;
    uint32_t kernel_events = user_events;

    if ((op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD) && event != NULL && simfaults_is_inet_fd_fast(fd)) {
        struct simfaultsFdInfo fdi;
        struct simfaultsBlockState st = query_fd_block_state(fd, &fdi);
        maybe_complete_blackholed_connect(fd, &fdi, &st);
        kernel_events = compute_masked_epoll_events(user_events, &st);
        eff_ev = *event;
        eff_ev.events = kernel_events;
        pass_ev = &eff_ev;
    }

    int rc = simfaults.syms.epoll_ctl_f(epfd, op, fd, pass_ev);
    if (rc == 0 && fd >= 0 && fd < SIMFAULTS_MAX_FDS) {
        int saved_err = errno;
        pthread_mutex_lock(&simfaults.fd_lock);
        if (op == EPOLL_CTL_DEL) {
            for (size_t i = 0; i < SIMFAULTS_MAX_EPOLL_INSTANCES; i++) {
                struct simfaultsEpollInstance *inst = &simfaults.epolls[i];
                if (inst->active && inst->epfd == epfd) {
                    for (size_t j = 0; j < inst->count; j++) {
                        if (inst->watches[j].fd == fd) {
                            inst->watches[j] = inst->watches[inst->count - 1];
                            inst->count--;
                            fd_epoll_dec_locked(fd);
                            break;
                        }
                    }
                    break;
                }
            }
        } else if ((op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD) && event != NULL) {
            struct simfaultsEpollInstance *inst = epoll_find_or_create_locked(epfd);
            if (inst) {
                bool found = false;
                for (size_t j = 0; j < inst->count; j++) {
                    if (inst->watches[j].fd == fd) {
                        inst->watches[j].user_events = user_events;
                        inst->watches[j].kernel_events = kernel_events;
                        inst->watches[j].user_data = event->data;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    if (inst->count >= inst->cap) {
                        size_t new_cap = inst->cap == 0 ? 32 : inst->cap * 2;
                        struct simfaultsEpollWatch *nw =
                            (struct simfaultsEpollWatch *)realloc(inst->watches, new_cap * sizeof(*nw));
                        if (nw) {
                            inst->watches = nw;
                            inst->cap = new_cap;
                        }
                    }
                    if (inst->count < inst->cap) {
                        inst->watches[inst->count].fd = fd;
                        inst->watches[inst->count].user_events = user_events;
                        inst->watches[inst->count].kernel_events = kernel_events;
                        inst->watches[inst->count].user_data = event->data;
                        inst->count++;
                        fd_epoll_inc_locked(fd);
                    }
                }
            }
        }
        pthread_mutex_unlock(&simfaults.fd_lock);
        errno = saved_err;
    }
    tls_in_shim--;
    return rc;
}

int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.epoll_wait_f(epfd, events, maxevents, timeout);

    tls_in_shim++;
    int ret = simfaults_epoll_wait_common(epfd, events, maxevents, timeout, false, NULL);
    tls_in_shim--;
    return ret;
}

int epoll_pwait(int epfd, struct epoll_event *events, int maxevents, int timeout, const sigset_t *sigmask) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.epoll_pwait_f(epfd, events, maxevents, timeout, sigmask);

    tls_in_shim++;
    int ret = simfaults_epoll_wait_common(epfd, events, maxevents, timeout, true, sigmask);
    tls_in_shim--;
    return ret;
}

static int prepare_masked_pollfds(const struct pollfd *orig,
                                  struct pollfd *masked,
                                  struct pollfd *out_fds,
                                  nfds_t nfds) {
    int synth_resets = 0;
    for (nfds_t i = 0; i < nfds; i++) {
        masked[i] = orig[i];
        masked[i].revents = 0;
        if (out_fds) out_fds[i].revents = 0;
        int pfd = orig[i].fd;
        if (pfd < 0 || !simfaults_is_inet_fd_fast(pfd)) continue;

        struct simfaultsFdInfo fdi;
        struct simfaultsBlockState st = query_fd_block_state(pfd, &fdi);
        maybe_complete_blackholed_connect(pfd, &fdi, &st);

        bool reset_in = st.block_in && st.in_mode == SIMFAULTS_PART_REJECT_ECONNRESET &&
                        (orig[i].events & (POLLIN | POLLRDNORM | POLLPRI)) != 0;
        bool reset_out = st.block_out && st.out_mode == SIMFAULTS_PART_REJECT_ECONNRESET &&
                         (orig[i].events & (POLLOUT | POLLWRNORM)) != 0;
        if (reset_in || reset_out) {
            if (out_fds) out_fds[i].revents = (short)(POLLERR | POLLHUP);
            synth_resets++;
            continue;
        }

        short ev = orig[i].events;
        if (st.block_in && st.in_mode == SIMFAULTS_PART_BLACKHOLE) {
            ev = (short)(ev & ~(POLLIN | POLLRDNORM | POLLPRI));
        }
        if (st.block_out && st.out_mode == SIMFAULTS_PART_BLACKHOLE) {
            ev = (short)(ev & ~(POLLOUT | POLLWRNORM));
        }
        masked[i].events = ev;
        if (ev == 0 && orig[i].events != 0) {
            masked[i].fd = -1; /* Ignore completely blackholed FD during kernel poll. */
        }
    }
    return synth_resets;
}

static int simfaults_poll_common(struct pollfd *fds,
                                 nfds_t nfds,
                                 bool zero_timeout,
                                 bool infinite,
                                 int64_t target_v_mono,
                                 bool is_ppoll,
                                 const sigset_t *sigmask) {
    struct pollfd stack_buf[256];
    struct pollfd *masked = stack_buf;
    if (nfds > 256) {
        masked = (struct pollfd *)malloc(nfds * sizeof(struct pollfd));
        if (!masked) {
            errno = ENOMEM;
            return -1;
        }
    }

    int ret = 0;
    for (;;) {
        simfaults_maybe_pause();
        int resets = (fds && nfds > 0) ? prepare_masked_pollfds(fds, masked, fds, nfds) : 0;
        if (resets > 0) {
            ret = resets;
            break;
        }

        if (zero_timeout) {
            if (is_ppoll) {
                struct timespec z = {0, 0};
                ret = simfaults.syms.ppoll_f(fds ? masked : NULL, nfds, &z, sigmask);
            } else {
                ret = simfaults.syms.poll_f(fds ? masked : NULL, nfds, 0);
            }
            if (ret > 0 && fds) {
                for (nfds_t i = 0; i < nfds; i++) fds[i].revents = masked[i].revents;
            }
            break;
        }

        bool expired = false;
        int64_t slice_ns = compute_wait_slice_ns(infinite, target_v_mono, &expired);
        if (expired) {
            if (fds) {
                for (nfds_t i = 0; i < nfds; i++) fds[i].revents = 0;
            }
            ret = 0;
            break;
        }

        if (is_ppoll) {
            struct timespec slice_ts;
            const struct timespec *arg_ts = NULL;
            if (slice_ns >= 0) {
                slice_ts = ns_to_ts(slice_ns);
                arg_ts = &slice_ts;
            }
            ret = simfaults.syms.ppoll_f(fds ? masked : NULL, nfds, arg_ts, sigmask);
            if (ret != 0 || arg_ts == NULL) {
                if (ret > 0 && fds) {
                    for (nfds_t i = 0; i < nfds; i++) fds[i].revents = masked[i].revents;
                }
                break;
            }
        } else {
            int slice_ms = slice_ns_to_poll_ms(slice_ns);
            ret = simfaults.syms.poll_f(fds ? masked : NULL, nfds, slice_ms);
            if (ret != 0 || slice_ms < 0) {
                if (ret > 0 && fds) {
                    for (nfds_t i = 0; i < nfds; i++) fds[i].revents = masked[i].revents;
                }
                break;
            }
        }
    }

    if (masked != stack_buf) free(masked);
    return ret;
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.poll_f(fds, nfds, timeout);

    tls_in_shim++;
    bool zero = (timeout == 0);
    bool infinite = (timeout < 0);
    int64_t target_v_mono =
        (zero || infinite) ? 0 : (read_virtual_monotonic_ns(false) + (int64_t)timeout * SIMFAULTS_NS_PER_MS);
    int ret = simfaults_poll_common(fds, nfds, zero, infinite, target_v_mono, false, NULL);
    tls_in_shim--;
    return ret;
}

int ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *tmo_p, const sigset_t *sigmask) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.ppoll_f(fds, nfds, tmo_p, sigmask);

    if (tmo_p && (tmo_p->tv_sec < 0 || tmo_p->tv_nsec < 0 || tmo_p->tv_nsec >= SIMFAULTS_NS_PER_SEC)) {
        errno = EINVAL;
        return -1;
    }

    tls_in_shim++;
    bool zero = (tmo_p && tmo_p->tv_sec == 0 && tmo_p->tv_nsec == 0);
    bool infinite = (tmo_p == NULL);
    int64_t target_v_mono = (zero || infinite) ? 0 : (read_virtual_monotonic_ns(false) + ts_to_ns(tmo_p));
    int ret = simfaults_poll_common(fds, nfds, zero, infinite, target_v_mono, true, sigmask);
    tls_in_shim--;
    return ret;
}

/* Masks blackholed FDs out of readfds/writefds; returns count of ready RejectEconnreset FDs
 * (populating readfds/writefds with those FDs) if any requested FD is in RejectEconnreset. */
static int apply_select_partition_mask(int nfds,
                                       const fd_set *orig_r,
                                       const fd_set *orig_w,
                                       const fd_set *orig_e,
                                       fd_set *out_r,
                                       fd_set *out_w,
                                       fd_set *out_e) {
    if (out_r) *out_r = *orig_r;
    if (out_w) *out_w = *orig_w;
    if (out_e) *out_e = *orig_e;

    if (!simfaults.live_enabled && atomic_load_explicit(&g_partition_rule_count, memory_order_acquire) == 0) {
        return 0;
    }

    int limit = nfds;
    if (limit < 0) limit = 0;
    if (limit > FD_SETSIZE) limit = FD_SETSIZE;

    fd_set rst_r, rst_w;
    FD_ZERO(&rst_r);
    FD_ZERO(&rst_w);
    int rst_count = 0;

    for (int fd = 0; fd < limit; fd++) {
        bool want_r = out_r && FD_ISSET(fd, out_r);
        bool want_w = out_w && FD_ISSET(fd, out_w);
        if (!want_r && !want_w) continue;
        if (!simfaults_is_inet_fd_fast(fd)) continue;

        struct simfaultsFdInfo fdi;
        struct simfaultsBlockState st = query_fd_block_state(fd, &fdi);
        maybe_complete_blackholed_connect(fd, &fdi, &st);

        if (want_r && st.block_in) {
            if (st.in_mode == SIMFAULTS_PART_REJECT_ECONNRESET) {
                FD_SET(fd, &rst_r);
                rst_count++;
            } else {
                FD_CLR(fd, out_r);
            }
        }
        if (want_w && st.block_out) {
            if (st.out_mode == SIMFAULTS_PART_REJECT_ECONNRESET) {
                FD_SET(fd, &rst_w);
                rst_count++;
            } else {
                FD_CLR(fd, out_w);
            }
        }
    }

    if (rst_count > 0) {
        if (out_r) *out_r = rst_r;
        if (out_w) *out_w = rst_w;
        if (out_e) FD_ZERO(out_e);
    }
    return rst_count;
}

int select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.select_f(nfds, readfds, writefds, exceptfds, timeout);

    if (timeout && (timeout->tv_sec < 0 || timeout->tv_usec < 0 || timeout->tv_usec >= 1000000)) {
        errno = EINVAL;
        return -1;
    }

    tls_in_shim++;
    simfaults_maybe_pause();

    fd_set orig_r, orig_w, orig_e;
    if (readfds) orig_r = *readfds;
    if (writefds) orig_w = *writefds;
    if (exceptfds) orig_e = *exceptfds;

    if (timeout && timeout->tv_sec == 0 && timeout->tv_usec == 0) {
        int rst = apply_select_partition_mask(nfds, &orig_r, &orig_w, &orig_e, readfds, writefds, exceptfds);
        if (rst > 0) {
            tls_in_shim--;
            return rst;
        }
        int r = simfaults.syms.select_f(nfds, readfds, writefds, exceptfds, timeout);
        tls_in_shim--;
        return r;
    }

    bool infinite = (timeout == NULL);
    int64_t target_v_mono = 0;
    if (!infinite) {
        int64_t req_ns = (int64_t)timeout->tv_sec * SIMFAULTS_NS_PER_SEC + (int64_t)timeout->tv_usec * SIMFAULTS_NS_PER_US;
        target_v_mono = read_virtual_monotonic_ns(false) + req_ns;
    }

    int ret = 0;
    for (;;) {
        simfaults_maybe_pause();
        int rst = apply_select_partition_mask(nfds, &orig_r, &orig_w, &orig_e, readfds, writefds, exceptfds);
        if (rst > 0) {
            ret = rst;
            break;
        }

        bool expired = false;
        int64_t slice_ns = compute_wait_slice_ns(infinite, target_v_mono, &expired);
        if (expired) {
            if (readfds) FD_ZERO(readfds);
            if (writefds) FD_ZERO(writefds);
            if (exceptfds) FD_ZERO(exceptfds);
            if (timeout) {
                timeout->tv_sec = 0;
                timeout->tv_usec = 0;
            }
            ret = 0;
            break;
        }

        struct timeval slice_tv;
        struct timeval *arg_tv = NULL;
        if (slice_ns >= 0) {
            int64_t usec = (slice_ns + SIMFAULTS_NS_PER_US - 1) / SIMFAULTS_NS_PER_US;
            slice_tv.tv_sec = (time_t)(usec / 1000000LL);
            slice_tv.tv_usec = (suseconds_t)(usec % 1000000LL);
            arg_tv = &slice_tv;
        }
        ret = simfaults.syms.select_f(nfds, readfds, writefds, exceptfds, arg_tv);
        if (ret != 0 || arg_tv == NULL) {
            if (ret > 0 && timeout) {
                int64_t left = target_v_mono - read_virtual_monotonic_ns(false);
                *timeout = ns_to_tv(left > 0 ? left : 0);
            }
            break;
        }
    }
    tls_in_shim--;
    return ret;
}

int pselect(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, const struct timespec *timeout, const sigset_t *sigmask) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.pselect_f(nfds, readfds, writefds, exceptfds, timeout, sigmask);

    if (timeout && (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= SIMFAULTS_NS_PER_SEC)) {
        errno = EINVAL;
        return -1;
    }

    tls_in_shim++;
    simfaults_maybe_pause();

    fd_set orig_r, orig_w, orig_e;
    if (readfds) orig_r = *readfds;
    if (writefds) orig_w = *writefds;
    if (exceptfds) orig_e = *exceptfds;

    if (timeout && timeout->tv_sec == 0 && timeout->tv_nsec == 0) {
        int rst = apply_select_partition_mask(nfds, &orig_r, &orig_w, &orig_e, readfds, writefds, exceptfds);
        if (rst > 0) {
            tls_in_shim--;
            return rst;
        }
        int r = simfaults.syms.pselect_f(nfds, readfds, writefds, exceptfds, timeout, sigmask);
        tls_in_shim--;
        return r;
    }

    bool infinite = (timeout == NULL);
    int64_t target_v_mono = infinite ? 0 : (read_virtual_monotonic_ns(false) + ts_to_ns(timeout));

    int ret = 0;
    for (;;) {
        simfaults_maybe_pause();
        int rst = apply_select_partition_mask(nfds, &orig_r, &orig_w, &orig_e, readfds, writefds, exceptfds);
        if (rst > 0) {
            ret = rst;
            break;
        }

        bool expired = false;
        int64_t slice_ns = compute_wait_slice_ns(infinite, target_v_mono, &expired);
        if (expired) {
            if (readfds) FD_ZERO(readfds);
            if (writefds) FD_ZERO(writefds);
            if (exceptfds) FD_ZERO(exceptfds);
            ret = 0;
            break;
        }

        struct timespec slice_ts;
        const struct timespec *arg_ts = NULL;
        if (slice_ns >= 0) {
            slice_ts = ns_to_ts(slice_ns);
            arg_ts = &slice_ts;
        }
        ret = simfaults.syms.pselect_f(nfds, readfds, writefds, exceptfds, arg_ts, sigmask);
        if (ret != 0 || arg_ts == NULL) break;
    }
    tls_in_shim--;
    return ret;
}

/* --------------------------------------------------------------------------
 * Interposed FD lifecycle & socket I/O syscalls (partition enforcement + reuse hygiene)
 * -------------------------------------------------------------------------- */

int socket(int domain, int type, int protocol) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.socket_f(domain, type, protocol);

    tls_in_shim++;
    int fd = simfaults.syms.socket_f(domain, type, protocol);
    if (fd >= 0) {
        if (domain == AF_INET || domain == AF_INET6) {
            int base_type = type;
#ifdef SOCK_NONBLOCK
            base_type &= ~SOCK_NONBLOCK;
#endif
#ifdef SOCK_CLOEXEC
            base_type &= ~SOCK_CLOEXEC;
#endif
            fd_mark_inet(fd, (type & SOCK_NONBLOCK) != 0, base_type == SOCK_STREAM);
        } else {
            fd_forget(fd);
        }
    }
    tls_in_shim--;
    return fd;
}

int socketpair(int domain, int type, int protocol, int sv[2]) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.socketpair_f(domain, type, protocol, sv);

    tls_in_shim++;
    int rc = simfaults.syms.socketpair_f(domain, type, protocol, sv);
    if (rc == 0 && sv) {
        fd_forget(sv[0]);
        fd_forget(sv[1]);
    }
    tls_in_shim--;
    return rc;
}

int pipe(int pipefd[2]) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.pipe_f(pipefd);

    tls_in_shim++;
    int rc = simfaults.syms.pipe_f(pipefd);
    if (rc == 0 && pipefd) {
        fd_forget(pipefd[0]);
        fd_forget(pipefd[1]);
    }
    tls_in_shim--;
    return rc;
}

int pipe2(int pipefd[2], int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.pipe2_f(pipefd, flags);

    tls_in_shim++;
    int rc = simfaults.syms.pipe2_f(pipefd, flags);
    if (rc == 0 && pipefd) {
        fd_forget(pipefd[0]);
        fd_forget(pipefd[1]);
    }
    tls_in_shim--;
    return rc;
}

int eventfd(unsigned int initval, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.eventfd_f(initval, flags);

    tls_in_shim++;
    int fd = simfaults.syms.eventfd_f(initval, flags);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int epoll_create(int size) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.epoll_create_f(size);

    tls_in_shim++;
    int epfd = simfaults.syms.epoll_create_f(size);
    if (epfd >= 0) epoll_register_epfd(epfd);
    tls_in_shim--;
    return epfd;
}

int epoll_create1(int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.epoll_create1_f(flags);

    tls_in_shim++;
    int epfd = simfaults.syms.epoll_create1_f(flags);
    if (epfd >= 0) epoll_register_epfd(epfd);
    tls_in_shim--;
    return epfd;
}

int open(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool has_mode = (flags & (O_CREAT | O_TMPFILE)) != 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    if (tls_in_shim > 0) {
        if (simfaults.syms.open_f) {
            return has_mode ? simfaults.syms.open_f(pathname, flags, mode) : simfaults.syms.open_f(pathname, flags);
        }
        return (int)syscall(SYS_openat, AT_FDCWD, pathname, flags, mode);
    }
    simfaults_ensure_init();
    tls_in_shim++;
    int fd = has_mode ? simfaults.syms.open_f(pathname, flags, mode) : simfaults.syms.open_f(pathname, flags);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int open64(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool has_mode = (flags & (O_CREAT | O_TMPFILE)) != 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    if (tls_in_shim > 0) {
        open_fn fn = simfaults.syms.open64_f ? simfaults.syms.open64_f : simfaults.syms.open_f;
        if (fn) return has_mode ? fn(pathname, flags, mode) : fn(pathname, flags);
        return (int)syscall(SYS_openat, AT_FDCWD, pathname, flags, mode);
    }
    simfaults_ensure_init();
    open_fn fn = simfaults.syms.open64_f ? simfaults.syms.open64_f : simfaults.syms.open_f;
    tls_in_shim++;
    int fd = has_mode ? fn(pathname, flags, mode) : fn(pathname, flags);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool has_mode = (flags & (O_CREAT | O_TMPFILE)) != 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    if (tls_in_shim > 0) {
        if (simfaults.syms.openat_f) {
            return has_mode ? simfaults.syms.openat_f(dirfd, pathname, flags, mode)
                            : simfaults.syms.openat_f(dirfd, pathname, flags);
        }
        return (int)syscall(SYS_openat, dirfd, pathname, flags, mode);
    }
    simfaults_ensure_init();
    tls_in_shim++;
    int fd = has_mode ? simfaults.syms.openat_f(dirfd, pathname, flags, mode)
                      : simfaults.syms.openat_f(dirfd, pathname, flags);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int openat64(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool has_mode = (flags & (O_CREAT | O_TMPFILE)) != 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    if (tls_in_shim > 0) {
        openat_fn fn = simfaults.syms.openat64_f ? simfaults.syms.openat64_f : simfaults.syms.openat_f;
        if (fn) return has_mode ? fn(dirfd, pathname, flags, mode) : fn(dirfd, pathname, flags);
        return (int)syscall(SYS_openat, dirfd, pathname, flags, mode);
    }
    simfaults_ensure_init();
    openat_fn fn = simfaults.syms.openat64_f ? simfaults.syms.openat64_f : simfaults.syms.openat_f;
    tls_in_shim++;
    int fd = has_mode ? fn(dirfd, pathname, flags, mode) : fn(dirfd, pathname, flags);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int creat(const char *pathname, mode_t mode) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.creat_f(pathname, mode);
    tls_in_shim++;
    int fd = simfaults.syms.creat_f(pathname, mode);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int creat64(const char *pathname, mode_t mode) {
    simfaults_ensure_init();
    creat_fn fn = simfaults.syms.creat64_f ? simfaults.syms.creat64_f : simfaults.syms.creat_f;
    if (tls_in_shim > 0) return fn(pathname, mode);
    tls_in_shim++;
    int fd = fn(pathname, mode);
    if (fd >= 0) fd_forget(fd);
    tls_in_shim--;
    return fd;
}

int dup(int oldfd) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.dup_f(oldfd);
    tls_in_shim++;
    int newfd = simfaults.syms.dup_f(oldfd);
    if (newfd >= 0) fd_dup_copy(oldfd, newfd);
    tls_in_shim--;
    return newfd;
}

int dup2(int oldfd, int newfd) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.dup2_f(oldfd, newfd);
    tls_in_shim++;
    int rc = simfaults.syms.dup2_f(oldfd, newfd);
    if (rc >= 0) {
        if (oldfd != rc) fd_dup_copy(oldfd, rc);
    }
    tls_in_shim--;
    return rc;
}

int dup3(int oldfd, int newfd, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.dup3_f(oldfd, newfd, flags);
    tls_in_shim++;
    int rc = simfaults.syms.dup3_f(oldfd, newfd, flags);
    if (rc >= 0 && oldfd != rc) fd_dup_copy(oldfd, rc);
    tls_in_shim--;
    return rc;
}

static int fcntl_impl(fcntl_fn fn, int fd, int cmd, unsigned long arg) {
    if (tls_in_shim > 0) return fn(fd, cmd, arg);

    tls_in_shim++;
    int rc = fn(fd, cmd, arg);
    if (rc >= 0) {
        if (cmd == F_SETFL && fd >= 0 && fd < SIMFAULTS_MAX_FDS && simfaults_is_inet_fd_fast(fd)) {
            pthread_mutex_lock(&simfaults.fd_lock);
            simfaults.fds[fd].nonblocking = ((int)arg & O_NONBLOCK) != 0;
            pthread_mutex_unlock(&simfaults.fd_lock);
        } else if (cmd == F_DUPFD
#ifdef F_DUPFD_CLOEXEC
                   || cmd == F_DUPFD_CLOEXEC
#endif
        ) {
            fd_dup_copy(fd, rc);
        }
    }
    tls_in_shim--;
    return rc;
}

int fcntl(int fd, int cmd, ...) {
    simfaults_ensure_init();
    va_list ap;
    va_start(ap, cmd);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);
    return fcntl_impl(simfaults.syms.fcntl_f, fd, cmd, arg);
}

/* Binaries built with -D_FILE_OFFSET_BITS=64 (including Valkey) bind fcntl()
 * calls to glibc's fcntl64 symbol; hook it too so F_SETFL O_NONBLOCK toggles
 * (e.g. anetBlock() before blocking TLS RDB sync reads) stay synchronized. */
int fcntl64(int fd, int cmd, ...) {
    simfaults_ensure_init();
    va_list ap;
    va_start(ap, cmd);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);
    fcntl_fn fn = simfaults.syms.fcntl64_f ? simfaults.syms.fcntl64_f : simfaults.syms.fcntl_f;
    return fcntl_impl(fn, fd, cmd, arg);
}

int close(int fd) {
    if (tls_in_shim > 0) {
        return simfaults.syms.close_f ? simfaults.syms.close_f(fd) : (int)syscall(SYS_close, fd);
    }
    simfaults_ensure_init();

    tls_in_shim++;
    fd_on_close(fd);
    int rc = simfaults.syms.close_f(fd);
    tls_in_shim--;
    return rc;
}

int listen(int sockfd, int backlog) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.listen_f(sockfd, backlog);

    tls_in_shim++;
    int rc = simfaults.syms.listen_f(sockfd, backlog);
    int saved = errno;
    if (rc == 0 && sockfd >= 0 && sockfd < SIMFAULTS_MAX_FDS) {
        pthread_mutex_lock(&simfaults.fd_lock);
        simfaults.fds[sockfd].is_listener = true;
        pthread_mutex_unlock(&simfaults.fd_lock);
    }
    tls_in_shim--;
    errno = saved;
    return rc;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.bind_f(sockfd, addr, addrlen);

    tls_in_shim++;
    int rc = simfaults.syms.bind_f(sockfd, addr, addrlen);
    if (rc == 0 && sockfd >= 0 && sockfd < SIMFAULTS_MAX_FDS && simfaults_is_inet_fd_fast(sockfd)) {
        uint32_t ip = 0;
        uint16_t port = 0;
        if (extract_ipv4_port(addr, addrlen, &ip, &port)) {
            if (port == 0 && simfaults.syms.getsockname_f) {
                struct sockaddr_storage ss;
                socklen_t slen = (socklen_t)sizeof(ss);
                if (simfaults.syms.getsockname_f(sockfd, (struct sockaddr *)&ss, &slen) == 0) {
                    (void)extract_ipv4_port((const struct sockaddr *)&ss, slen, &ip, &port);
                }
            }
            pthread_mutex_lock(&simfaults.fd_lock);
            simfaults.fds[sockfd].local_ipv4_net = ip;
            simfaults.fds[sockfd].local_port = port;
            simfaults.fds[sockfd].has_local = true;
            pthread_mutex_unlock(&simfaults.fd_lock);
        }
    }
    tls_in_shim--;
    return rc;
}

static void fd_mark_connect_tcp_if_eligible(int sockfd) {
    if (sockfd < 0 || sockfd >= SIMFAULTS_MAX_FDS) return;
    pthread_mutex_lock(&simfaults.fd_lock);
    if (simfaults.fds[sockfd].is_inet_sock && simfaults.fds[sockfd].is_tcp_sock && !simfaults.fds[sockfd].is_connect_tcp &&
        !simfaults.fds[sockfd].is_accepted_tcp) {
        simfaults.fds[sockfd].is_connect_tcp = true;
        simfaults.open_connect_tcp_fds++;
        atomic_store_explicit(&g_fd_is_tcp_io[sockfd], 1u, memory_order_release);
    }
    pthread_mutex_unlock(&simfaults.fd_lock);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.connect_f(sockfd, addr, addrlen);

    tls_in_shim++;
    simfaults_maybe_pause();

    uint32_t peer_ip = 0;
    uint16_t peer_port = 0;
    bool is_inet_fd = (sockfd >= 0 && sockfd < SIMFAULTS_MAX_FDS && simfaults_is_inet_fd_fast(sockfd));
    bool is_ip4 = (is_inet_fd && extract_ipv4_port(addr, addrlen, &peer_ip, &peer_port));
    bool is_inet_addr = is_ip4 || (is_inet_fd && addr != NULL && addrlen >= (socklen_t)sizeof(sa_family_t) &&
                                   (addr->sa_family == AF_INET || addr->sa_family == AF_INET6));
    bool is_internal_rpc = is_ip4 && is_internal_rpc_peer(peer_ip, peer_port);
    if (is_ip4) {
        struct simfaultsFdInfo snap;
        pthread_mutex_lock(&simfaults.fd_lock);
        simfaults.fds[sockfd].peer_ipv4_net = peer_ip;
        simfaults.fds[sockfd].peer_port = peer_port;
        simfaults.fds[sockfd].has_peer = true;
        simfaults.fds[sockfd].connect_blackholed = false;
        snap = simfaults.fds[sockfd];
        pthread_mutex_unlock(&simfaults.fd_lock);

        struct simfaultsBlockState st = query_peer_block_state(snap.local_ipv4_net, snap.local_port, peer_ip, peer_port);
        if (st.block_out) {
            if (st.out_mode == SIMFAULTS_PART_REJECT_ECONNRESET) {
                tls_in_shim--;
                errno = ECONNRESET;
                return -1;
            }
            if (snap.nonblocking) {
                pthread_mutex_lock(&simfaults.fd_lock);
                if (addrlen <= (socklen_t)sizeof(simfaults.fds[sockfd].saved_peer_addr)) {
                    memcpy(&simfaults.fds[sockfd].saved_peer_addr, addr, (size_t)addrlen);
                    simfaults.fds[sockfd].saved_peer_len = addrlen;
                    simfaults.fds[sockfd].connect_blackholed = true;
                }
                pthread_mutex_unlock(&simfaults.fd_lock);
                if (!is_internal_rpc) fd_mark_connect_tcp_if_eligible(sockfd);
                tls_in_shim--;
                errno = EINPROGRESS;
                return -1;
            }
            if (wait_blackhole_or_timeout(sockfd, true, true, snap.local_ipv4_net, snap.local_port, peer_ip, peer_port) != 0) {
                int err = errno;
                tls_in_shim--;
                errno = err;
                return -1;
            }
        }
    }

    int rc = simfaults.syms.connect_f(sockfd, addr, addrlen);
    int saved_err = errno;
    if ((rc == 0 || saved_err == EINPROGRESS) && is_inet_addr && !is_internal_rpc) {
        fd_mark_connect_tcp_if_eligible(sockfd);
    }
    if ((rc == 0 || saved_err == EINPROGRESS) && is_ip4 && simfaults.syms.getsockname_f) {
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        if (simfaults.syms.getsockname_f(sockfd, (struct sockaddr *)&ss, &slen) == 0) {
            uint32_t lip = 0;
            uint16_t lport = 0;
            if (extract_ipv4_port((const struct sockaddr *)&ss, slen, &lip, &lport)) {
                pthread_mutex_lock(&simfaults.fd_lock);
                simfaults.fds[sockfd].local_ipv4_net = lip;
                simfaults.fds[sockfd].local_port = lport;
                simfaults.fds[sockfd].has_local = true;
                pthread_mutex_unlock(&simfaults.fd_lock);
            }
        }
    }
    tls_in_shim--;
    errno = saved_err;
    return rc;
}

static int handle_accepted_fd(int newfd, const struct sockaddr *addr, socklen_t addrlen, bool nonblocking) {
    if (newfd < 0) return newfd;
    uint32_t pip = 0;
    uint16_t pport = 0;
    bool has_peer = extract_ipv4_port(addr, addrlen, &pip, &pport);
    bool is_inet_peer = has_peer || (addr != NULL && addrlen >= (socklen_t)sizeof(sa_family_t) &&
                                     (addr->sa_family == AF_INET || addr->sa_family == AF_INET6));
    if (!has_peer && simfaults.syms.getpeername_f) {
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        if (simfaults.syms.getpeername_f(newfd, (struct sockaddr *)&ss, &slen) == 0) {
            has_peer = extract_ipv4_port((const struct sockaddr *)&ss, slen, &pip, &pport);
            if (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) {
                is_inet_peer = true;
            }
        }
    }
    if (!is_inet_peer) {
        fd_forget(newfd);
        return newfd;
    }

    uint32_t lip = 0;
    uint16_t lport = 0;
    bool has_local = false;
    if (has_peer && simfaults.syms.getsockname_f) {
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        if (simfaults.syms.getsockname_f(newfd, (struct sockaddr *)&ss, &slen) == 0) {
            has_local = extract_ipv4_port((const struct sockaddr *)&ss, slen, &lip, &lport);
        }
    }

    if (has_peer) {
        struct simfaultsBlockState st = query_peer_block_state(lip, lport, pip, pport);
        if ((st.block_in && st.in_mode == SIMFAULTS_PART_REJECT_ECONNRESET) ||
            (st.block_out && st.out_mode == SIMFAULTS_PART_REJECT_ECONNRESET)) {
            int old_cancel = simfaults_cancel_disable();
            (void)simfaults.syms.close_f(newfd);
            fd_forget(newfd);
            simfaults_cancel_restore(old_cancel);
            errno = ECONNABORTED;
            return -1;
        }
    }

    bool track_tcp = !(has_peer && is_internal_rpc_peer(pip, pport)) && !(has_local && is_internal_rpc_peer(lip, lport));
    if (newfd < SIMFAULTS_MAX_FDS) {
        pthread_mutex_lock(&simfaults.fd_lock);
        epoll_remove_fd_from_all_locked(newfd);
        epoll_unregister_epfd_locked(newfd);
        fd_clear_locked(newfd, false);
        simfaults.fds[newfd].is_inet_sock = true;
        simfaults.fds[newfd].is_tcp_sock = true;
        simfaults.fds[newfd].nonblocking = nonblocking;
        simfaults.fds[newfd].has_peer = has_peer;
        simfaults.fds[newfd].peer_ipv4_net = pip;
        simfaults.fds[newfd].peer_port = pport;
        simfaults.fds[newfd].has_local = has_local;
        simfaults.fds[newfd].local_ipv4_net = lip;
        simfaults.fds[newfd].local_port = lport;
        atomic_store_explicit(&g_fd_is_inet[newfd], 1u, memory_order_release);
        if (track_tcp) {
            simfaults.fds[newfd].is_accepted_tcp = true;
            simfaults.open_accepted_tcp_fds++;
            simfaults.total_accepts++;
            atomic_store_explicit(&g_fd_is_tcp_io[newfd], 1u, memory_order_release);
        }
        pthread_mutex_unlock(&simfaults.fd_lock);
    }
    return newfd;
}

int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.accept_f(sockfd, addr, addrlen);

    tls_in_shim++;
    simfaults_maybe_pause();
    int newfd = simfaults.syms.accept_f(sockfd, addr, addrlen);
    if (newfd >= 0) {
        socklen_t alen = (addr && addrlen) ? *addrlen : 0;
        newfd = handle_accepted_fd(newfd, addr, alen, false);
    }
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return newfd;
}

int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.accept4_f(sockfd, addr, addrlen, flags);

    tls_in_shim++;
    simfaults_maybe_pause();
    int newfd = simfaults.syms.accept4_f(sockfd, addr, addrlen, flags);
    if (newfd >= 0) {
        socklen_t alen = (addr && addrlen) ? *addrlen : 0;
        newfd = handle_accepted_fd(newfd, addr, alen, (flags & SOCK_NONBLOCK) != 0);
    }
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return newfd;
}

int getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.getsockopt_f(sockfd, level, optname, optval, optlen);

    tls_in_shim++;
    if (level == SOL_SOCKET && optname == SO_ERROR && optval && optlen && *optlen >= (socklen_t)sizeof(int) &&
        simfaults_is_inet_fd_fast(sockfd)) {
        struct simfaultsFdInfo fdi;
        struct simfaultsBlockState st = query_fd_block_state(sockfd, &fdi);
        maybe_complete_blackholed_connect(sockfd, &fdi, &st);
        if (st.block_out && st.out_mode == SIMFAULTS_PART_REJECT_ECONNRESET) {
            int err = ECONNRESET;
            memcpy(optval, &err, sizeof(err));
            *optlen = (socklen_t)sizeof(err);
            tls_in_shim--;
            return 0;
        }
    }
    int rc = simfaults.syms.getsockopt_f(sockfd, level, optname, optval, optlen);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

/* Enforces inbound or outbound partition rules before executing a socket I/O syscall.
 * Returns 0 if allowed to proceed, or -1 with errno set (EAGAIN / ECONNRESET / EINTR). */
static int enforce_socket_io(int fd, bool is_outbound, int msg_flags, const struct sockaddr *override_peer, socklen_t override_len) {
    if (!simfaults_is_inet_fd_fast(fd)) return 0;
    if (!simfaults.live_enabled && atomic_load_explicit(&g_partition_rule_count, memory_order_acquire) == 0) {
        return 0;
    }

    struct simfaultsFdInfo fdi;
    fd_refresh_endpoints(fd, &fdi);
    if (!fdi.is_inet_sock) return 0;

    uint32_t pip = fdi.peer_ipv4_net;
    uint16_t pport = fdi.peer_port;
    bool has_peer = fdi.has_peer;
    if (override_peer != NULL && override_len > 0) {
        if (extract_ipv4_port(override_peer, override_len, &pip, &pport)) {
            has_peer = true;
        }
    }
    if (!has_peer) return 0;

    struct simfaultsBlockState st = query_peer_block_state(fdi.local_ipv4_net, fdi.local_port, pip, pport);
    maybe_complete_blackholed_connect(fd, &fdi, &st);

    bool blocked = is_outbound ? st.block_out : st.block_in;
    SimfaultsPartitionMode mode = is_outbound ? st.out_mode : st.in_mode;
    if (!blocked) return 0;

    if (mode == SIMFAULTS_PART_REJECT_ECONNRESET) {
        errno = ECONNRESET;
        return -1;
    }
    if (fdi.nonblocking || (msg_flags & MSG_DONTWAIT) != 0) {
        errno = EAGAIN;
        return -1;
    }
    return wait_blackhole_or_timeout(fd, is_outbound, false, fdi.local_ipv4_net, fdi.local_port, pip, pport);
}

static int64_t sock_io_effective_end_ns_locked(size_t idx) {
    const struct simfaultsRuleEntry *r = &simfaults.rules[idx];
    uint64_t start_ms = r->rule.u.sock_io_fault.start_ms;
    uint64_t end_ms = start_ms + r->rule.u.sock_io_fault.duration_ms;
    int64_t eff_end = (end_ms > (uint64_t)(INT64_MAX / SIMFAULTS_NS_PER_MS))
                          ? INT64_MAX
                          : (int64_t)end_ms * SIMFAULTS_NS_PER_MS;
    for (size_t j = 0; j < simfaults.rule_count; j++) {
        const struct simfaultsRuleEntry *c = &simfaults.rules[j];
        if (c->rule.kind != SIMFAULTS_RULE_SOCK_IO_CLEAR) continue;
        if (c->rule.u.sock_io_clear.at_ms < start_ms) continue;
        int64_t c_ns = (c->rule.u.sock_io_clear.at_ms > (uint64_t)(INT64_MAX / SIMFAULTS_NS_PER_MS))
                           ? INT64_MAX
                           : (int64_t)c->rule.u.sock_io_clear.at_ms * SIMFAULTS_NS_PER_MS;
        if (c_ns < eff_end) eff_end = c_ns;
    }
    return eff_end;
}

/* Evaluates deterministic SOCK_IO_FAULT rules for accepted/outbound TCP FDs.
 * Returns 0 to proceed (with *short_bytes_out > 0 to cap outbound write len),
 * or -1 with errno set (EAGAIN / ECONNRESET / EPIPE). */
static int check_sock_io_fault(int fd, bool is_outbound, size_t *short_bytes_out) {
    if (short_bytes_out) *short_bytes_out = 0;
    if (fd < 0 || fd >= SIMFAULTS_MAX_FDS ||
        atomic_load_explicit(&g_fd_is_tcp_io[fd], memory_order_acquire) == 0) {
        return 0;
    }
    if (!simfaults.live_enabled &&
        atomic_load_explicit(&g_sock_io_fault_rule_count, memory_order_acquire) == 0) {
        return 0;
    }

    int64_t fast_now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    struct simfaultsClockSnapPlain snap;
    if (try_read_clock_snap(&snap) &&
        (snap.flags & SIMFAULTS_SNAP_HAS_SOCK_IO_FAULT) == 0u &&
        fast_now_sim < snap.next_live_poll_sim_ns) {
        return 0;
    }

    int err_out = 0;
    size_t cap_bytes = 0;
    simfaults_state_lock();
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    reload_live_locked(now_sim, false);
    advance_clocks_locked(now_sim);
    publish_clock_snap_locked();

    for (size_t i = 0; i < simfaults.rule_count; i++) {
        struct simfaultsRuleEntry *e = &simfaults.rules[i];
        if (e->rule.kind != SIMFAULTS_RULE_SOCK_IO_FAULT) continue;
        int64_t s_ns = (int64_t)e->rule.u.sock_io_fault.start_ms * SIMFAULTS_NS_PER_MS;
        int64_t eff_end = sock_io_effective_end_ns_locked(i);
        if (now_sim < s_ns || now_sim >= eff_end) continue;

        SimfaultsSockIoMode mode = e->rule.u.sock_io_fault.mode;
        if (!is_outbound && mode != SIMFAULTS_SOCK_IO_EAGAIN && mode != SIMFAULTS_SOCK_IO_ECONNRESET) {
            continue;
        }

        uint64_t *hits = is_outbound ? &e->sock_io_write_hits : &e->sock_io_read_hits;
        (*hits)++;
        uint32_t every_n = e->rule.u.sock_io_fault.every_n;
        if (every_n == 0 || (*hits % (uint64_t)every_n) != 0) continue;

        switch (mode) {
        case SIMFAULTS_SOCK_IO_SHORT_WRITE:
            cap_bytes = (size_t)e->rule.u.sock_io_fault.short_bytes;
            break;
        case SIMFAULTS_SOCK_IO_EAGAIN:
            err_out = EAGAIN;
            break;
        case SIMFAULTS_SOCK_IO_ECONNRESET:
            err_out = ECONNRESET;
            break;
        case SIMFAULTS_SOCK_IO_EPIPE:
            err_out = EPIPE;
            break;
        }
        break;
    }
    simfaults_state_unlock();

    if (err_out != 0) {
        errno = err_out;
        return -1;
    }
    if (short_bytes_out) *short_bytes_out = cap_bytes;
    return 0;
}

ssize_t read(int fd, void *buf, size_t count) {
    if (tls_in_shim > 0) {
        return simfaults.syms.read_f ? simfaults.syms.read_f(fd, buf, count)
                                     : (ssize_t)syscall(SYS_read, fd, buf, count);
    }
    simfaults_ensure_init();
    if (!simfaults_is_inet_fd_fast(fd)) return simfaults.syms.read_f(fd, buf, count);

    tls_in_shim++;
    if (enforce_socket_io(fd, false, 0, NULL, 0) != 0 || check_sock_io_fault(fd, false, NULL) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = simfaults.syms.read_f(fd, buf, count);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) return simfaults.syms.readv_f(fd, iov, iovcnt);

    tls_in_shim++;
    if (enforce_socket_io(fd, false, 0, NULL, 0) != 0 || check_sock_io_fault(fd, false, NULL) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = simfaults.syms.readv_f(fd, iov, iovcnt);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) return simfaults.syms.recv_f(fd, buf, len, flags);

    tls_in_shim++;
    if (enforce_socket_io(fd, false, flags, NULL, 0) != 0 || check_sock_io_fault(fd, false, NULL) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = simfaults.syms.recv_f(fd, buf, len, flags);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) {
        return simfaults.syms.recvfrom_f(fd, buf, len, flags, src_addr, addrlen);
    }

    tls_in_shim++;
    if (enforce_socket_io(fd, false, flags, NULL, 0) != 0 || check_sock_io_fault(fd, false, NULL) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = simfaults.syms.recvfrom_f(fd, buf, len, flags, src_addr, addrlen);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) return simfaults.syms.recvmsg_f(fd, msg, flags);

    tls_in_shim++;
    if (enforce_socket_io(fd, false, flags, NULL, 0) != 0 || check_sock_io_fault(fd, false, NULL) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = simfaults.syms.recvmsg_f(fd, msg, flags);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t write(int fd, const void *buf, size_t count) {
    if (tls_in_shim > 0) {
        return simfaults.syms.write_f ? simfaults.syms.write_f(fd, buf, count)
                                      : (ssize_t)syscall(SYS_write, fd, buf, count);
    }
    simfaults_ensure_init();
    if (!simfaults_is_inet_fd_fast(fd)) return simfaults.syms.write_f(fd, buf, count);

    tls_in_shim++;
    size_t short_bytes = 0;
    if (enforce_socket_io(fd, true, 0, NULL, 0) != 0 || check_sock_io_fault(fd, true, &short_bytes) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc;
    char psync_buf[256];
    size_t psync_len = 0;
    if (simfaults.planted_replica_truncate_psync &&
        maybe_rewrite_psync_offset(buf, count, psync_buf, sizeof(psync_buf), &psync_len)) {
        rc = simfaults.syms.write_f(fd, psync_buf, psync_len);
        if (rc == (ssize_t)psync_len) rc = (ssize_t)count;
    } else {
        size_t eff_count = (short_bytes > 0 && count > short_bytes) ? short_bytes : count;
        rc = simfaults.syms.write_f(fd, buf, eff_count);
    }
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) return simfaults.syms.writev_f(fd, iov, iovcnt);

    tls_in_shim++;
    size_t short_bytes = 0;
    if (enforce_socket_io(fd, true, 0, NULL, 0) != 0 || check_sock_io_fault(fd, true, &short_bytes) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = 0;
    bool did_short = false;
    if (short_bytes > 0 && iov != NULL && iovcnt > 0) {
        size_t total = 0;
        int first_nonempty = -1;
        for (int i = 0; i < iovcnt; i++) {
            if (iov[i].iov_len > 0 && first_nonempty < 0) first_nonempty = i;
            if (total > SIZE_MAX - iov[i].iov_len) {
                total = SIZE_MAX;
                break;
            }
            total += iov[i].iov_len;
        }
        if (total > short_bytes && first_nonempty >= 0) {
            size_t cap = iov[first_nonempty].iov_len < short_bytes ? iov[first_nonempty].iov_len : short_bytes;
            rc = simfaults.syms.write_f(fd, iov[first_nonempty].iov_base, cap);
            did_short = true;
        }
    }
    if (!did_short) {
        rc = simfaults.syms.writev_f(fd, iov, iovcnt);
    }
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t send(int fd, const void *buf, size_t len, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) return simfaults.syms.send_f(fd, buf, len, flags);

    tls_in_shim++;
    size_t short_bytes = 0;
    if (enforce_socket_io(fd, true, flags, NULL, 0) != 0 || check_sock_io_fault(fd, true, &short_bytes) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc;
    char psync_buf[256];
    size_t psync_len = 0;
    if (simfaults.planted_replica_truncate_psync &&
        maybe_rewrite_psync_offset(buf, len, psync_buf, sizeof(psync_buf), &psync_len)) {
        rc = simfaults.syms.send_f(fd, psync_buf, psync_len, flags);
        if (rc == (ssize_t)psync_len) rc = (ssize_t)len;
    } else {
        size_t eff_len = (short_bytes > 0 && len > short_bytes) ? short_bytes : len;
        rc = simfaults.syms.send_f(fd, buf, eff_len, flags);
    }
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) {
        return simfaults.syms.sendto_f(fd, buf, len, flags, dest_addr, addrlen);
    }

    tls_in_shim++;
    size_t short_bytes = 0;
    if (enforce_socket_io(fd, true, flags, dest_addr, addrlen) != 0 || check_sock_io_fault(fd, true, &short_bytes) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    size_t eff_len = (short_bytes > 0 && len > short_bytes) ? short_bytes : len;
    ssize_t rc = simfaults.syms.sendto_f(fd, buf, eff_len, flags, dest_addr, addrlen);
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    simfaults_ensure_init();
    if (tls_in_shim > 0 || !simfaults_is_inet_fd_fast(fd)) return simfaults.syms.sendmsg_f(fd, msg, flags);

    tls_in_shim++;
    const struct sockaddr *override_peer = (msg && msg->msg_name) ? (const struct sockaddr *)msg->msg_name : NULL;
    socklen_t override_len = msg ? msg->msg_namelen : 0;
    size_t short_bytes = 0;
    if (enforce_socket_io(fd, true, flags, override_peer, override_len) != 0 ||
        check_sock_io_fault(fd, true, &short_bytes) != 0) {
        int saved = errno;
        tls_in_shim--;
        errno = saved;
        return -1;
    }
    ssize_t rc = 0;
    bool did_short = false;
    if (short_bytes > 0 && msg != NULL && msg->msg_iov != NULL && msg->msg_iovlen > 0 && msg->msg_controllen == 0) {
        size_t total = 0;
        size_t first_nonempty = msg->msg_iovlen;
        for (size_t i = 0; i < (size_t)msg->msg_iovlen; i++) {
            if (msg->msg_iov[i].iov_len > 0 && first_nonempty == (size_t)msg->msg_iovlen) first_nonempty = i;
            if (total > SIZE_MAX - msg->msg_iov[i].iov_len) {
                total = SIZE_MAX;
                break;
            }
            total += msg->msg_iov[i].iov_len;
        }
        if (total > short_bytes && first_nonempty < (size_t)msg->msg_iovlen) {
            struct iovec siov;
            siov.iov_base = msg->msg_iov[first_nonempty].iov_base;
            siov.iov_len = msg->msg_iov[first_nonempty].iov_len < short_bytes ? msg->msg_iov[first_nonempty].iov_len
                                                                              : short_bytes;
            struct msghdr sm = *msg;
            sm.msg_iov = &siov;
            sm.msg_iovlen = 1;
            rc = simfaults.syms.sendmsg_f(fd, &sm, flags);
            did_short = true;
        }
    }
    if (!did_short) {
        rc = simfaults.syms.sendmsg_f(fd, msg, flags);
    }
    int saved = errno;
    tls_in_shim--;
    errno = saved;
    return rc;
}

/* --------------------------------------------------------------------------
 * Interposed pthread_cond_* (clock-aware deadline translation)
 * -------------------------------------------------------------------------- */

int pthread_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.pthread_cond_init_f(cond, attr);
    int rc = simfaults.syms.pthread_cond_init_f(cond, attr);
    if (rc == 0 && !ptr_is_null(cond)) {
        clockid_t clk = CLOCK_REALTIME;
        if (attr) (void)pthread_condattr_getclock(attr, &clk);
        cond_clock_set(cond, clk);
    }
    return rc;
}

int pthread_cond_destroy(pthread_cond_t *cond) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.pthread_cond_destroy_f(cond);
    int rc = simfaults.syms.pthread_cond_destroy_f(cond);
    if (rc == 0 && !ptr_is_null(cond)) {
        cond_clock_del(cond);
    }
    return rc;
}

int pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex, const struct timespec *abstime) {
    simfaults_ensure_init();
    if (tls_in_shim > 0) return simfaults.syms.pthread_cond_timedwait_f(cond, mutex, abstime);
    if (ptr_is_null(abstime) || abstime->tv_nsec < 0 || abstime->tv_nsec >= SIMFAULTS_NS_PER_SEC) {
        return EINVAL;
    }

    clockid_t clk = cond_clock_get(cond);
    bool is_rt = is_realtime_clock(clk);
    bool is_mono = is_monotonic_clock(clk);
    if (!is_rt && !is_mono) {
        return simfaults.syms.pthread_cond_timedwait_f(cond, mutex, abstime);
    }

    tls_in_shim++;
    int64_t target_v_ns = ts_to_ns(abstime);

    /* Pinned realtime: wait real delta relative to fixed_rt_ns on real CLOCK_REALTIME. */
    if (is_rt && simfaults.fixed_rt_enabled) {
        int64_t rem_ns = target_v_ns - simfaults.fixed_rt_ns;
        if (rem_ns <= 0) {
            tls_in_shim--;
            return ETIMEDOUT;
        }
        struct timespec real_abs = ns_to_ts(raw_clock_ns(CLOCK_REALTIME) + rem_ns);
        int rc = simfaults.syms.pthread_cond_timedwait_f(cond, mutex, &real_abs);
        tls_in_shim--;
        return rc;
    }

    int rc = 0;
    for (;;) {
        simfaults_state_lock();
        int64_t now_raw_mono = raw_clock_ns(CLOCK_MONOTONIC);
        int64_t now_sim = now_raw_mono - simfaults.origin_ns;
        reload_live_locked(now_sim, false);
        advance_clocks_locked(now_sim);
        publish_clock_snap_locked();

        int64_t now_v = is_rt ? simfaults.v_rt_ns
                              : (simfaults.v_mono_ns + (is_boottime_clock(clk) ? simfaults.init_boottime_offset_ns : 0));
        int64_t rem_v = target_v_ns - now_v;
        if (rem_v <= 0) {
            simfaults_state_unlock();
            rc = ETIMEDOUT;
            break;
        }

        int64_t next_bp = find_next_clock_breakpoint_locked(now_sim, INT64_MAX);
        int64_t bp_delta = (next_bp < INT64_MAX) ? (next_bp - now_sim) : INT64_MAX;

        int64_t real_needed = INT64_MAX;
        if (is_rt || !is_mono_frozen_locked(now_sim)) {
            SimfaultsClockTarget ctarget = is_rt ? SIMFAULTS_CLOCK_REALTIME : SIMFAULTS_CLOCK_MONOTONIC;
            int64_t ppm = active_skew_ppm_locked(now_sim, ctarget);
            int64_t denom = 1000000LL + ppm;
            if (denom <= 0) denom = 1;
            __int128 scaled = ((__int128)rem_v * 1000000LL + denom - 1) / denom;
            real_needed = (scaled > INT64_MAX) ? INT64_MAX : (int64_t)scaled;
        }

        int64_t slice = real_needed;
        if (bp_delta < slice) slice = bp_delta;
        if (simfaults.live_enabled && slice > SIMFAULTS_LIVE_POLL_SLICE_NS) {
            slice = SIMFAULTS_LIVE_POLL_SLICE_NS;
        }
        if (slice <= 0) slice = 1;

        int64_t raw_clk_now = is_rt ? raw_clock_ns(CLOCK_REALTIME) : now_raw_mono;
        struct timespec real_abs = ns_to_ts(raw_clk_now + slice);
        simfaults_state_unlock();

        rc = simfaults.syms.pthread_cond_timedwait_f(cond, mutex, &real_abs);
        if (rc != ETIMEDOUT) break;
    }

    tls_in_shim--;
    return rc;
}

/* Unskewed simulation monotonic clock exported for VALKEY_DST trace timestamps
 * so `node_trace.jsonl` `t_us` remains aligned with Shadow's global clock even
 * while Valkey observes injected monotonic jumps, skews, or frozen pauses. */
uint64_t simfaults_raw_monotonic_us(void) {
    simfaults_ensure_init();
    tls_in_shim++;
    int64_t now_sim = raw_clock_ns(CLOCK_MONOTONIC) - simfaults.origin_ns;
    tls_in_shim--;
    return sim_ns_to_t_us(now_sim);
}
