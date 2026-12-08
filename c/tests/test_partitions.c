/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#define _GNU_SOURCE

#include "simfaults_ctl.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL %s:%d: condition failed: %s (errno=%d %s)\n", \
                    __FILE__, __LINE__, #cond, errno, strerror(errno));         \
            exit(1);                                                            \
        }                                                                       \
    } while (0)

static int64_t now_mono_ms(void) {
    struct timespec ts = {0, 0};
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void write_file_str(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    size_t len = strlen(content);
    CHECK(write(fd, content, len) == (ssize_t)len);
    CHECK(close(fd) == 0);
}

static void append_file_str(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    size_t len = strlen(content);
    CHECK(write(fd, content, len) == (ssize_t)len);
    CHECK(close(fd) == 0);
}

static size_t read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        CHECK(n >= 0);
        if (n == 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    CHECK(close(fd) == 0);
    return total;
}

static int listen_tcp(const char *ip_str, uint16_t *port_out) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(s >= 0);
    int yes = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    CHECK(inet_pton(AF_INET, ip_str, &sin.sin_addr) == 1);
    sin.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    CHECK(listen(s, 8) == 0);
    socklen_t slen = sizeof(sin);
    CHECK(getsockname(s, (struct sockaddr *)&sin, &slen) == 0);
    *port_out = ntohs(sin.sin_port);
    return s;
}

static int connect_tcp(const char *bind_ip, const char *peer_ip, uint16_t peer_port, bool nonblock) {
    int flags = SOCK_STREAM | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    int s = socket(AF_INET, flags, 0);
    CHECK(s >= 0);
    if (bind_ip) {
        struct sockaddr_in lsin;
        memset(&lsin, 0, sizeof(lsin));
        lsin.sin_family = AF_INET;
        CHECK(inet_pton(AF_INET, bind_ip, &lsin.sin_addr) == 1);
        lsin.sin_port = 0;
        CHECK(bind(s, (struct sockaddr *)&lsin, sizeof(lsin)) == 0);
    }
    struct sockaddr_in psin;
    memset(&psin, 0, sizeof(psin));
    psin.sin_family = AF_INET;
    CHECK(inet_pton(AF_INET, peer_ip, &psin.sin_addr) == 1);
    psin.sin_port = htons(peer_port);
    int rc = connect(s, (struct sockaddr *)&psin, sizeof(psin));
    if (rc < 0 && !(nonblock && errno == EINPROGRESS)) {
        int saved = errno;
        close(s);
        errno = saved;
        return -1;
    }
    return s;
}

static void set_nonblock(int fd, bool nb) {
    int fl = fcntl(fd, F_GETFL, 0);
    CHECK(fl >= 0);
    if (nb) {
        fl |= O_NONBLOCK;
    } else {
        fl &= ~O_NONBLOCK;
    }
    CHECK(fcntl(fd, F_SETFL, fl) == 0);
}

/* --------------------------------------------------------------------------
 * 1. Header parser/formatter unit tests for PARTITION & HEAL
 * -------------------------------------------------------------------------- */

static void test_ctl_partition_parsers(void) {
    SimfaultsRule rule;
    char fmt[256];

    /* 6-token PARTITION defaults to blackhole. */
    CHECK(simfaults_parse_rule_line("PARTITION 100 500 n1 n2:6379 symmetric", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_PARTITION);
    CHECK(rule.u.partition.start_ms == 100 && rule.u.partition.end_ms == 500);
    CHECK(strcmp(rule.u.partition.src.node, "n1") == 0 && rule.u.partition.src.port == 0);
    CHECK(strcmp(rule.u.partition.dst.node, "n2") == 0 && rule.u.partition.dst.port == 6379);
    CHECK(rule.u.partition.direction == SIMFAULTS_PART_SYMMETRIC);
    CHECK(rule.u.partition.mode == SIMFAULTS_PART_BLACKHOLE);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "PARTITION 100 500 n1 n2:6379 symmetric blackhole") == 0);

    /* 7-token oneway reject_econnreset with wildcard & cluster bus port. */
    CHECK(simfaults_parse_rule_line("PARTITION 200 900 *:16379 n3:16379 oneway reject_econnreset # cmt", &rule) == 1);
    CHECK(rule.u.partition.src.port == 16379 && strcmp(rule.u.partition.src.node, "*") == 0);
    CHECK(rule.u.partition.dst.port == 16379 && strcmp(rule.u.partition.dst.node, "n3") == 0);
    CHECK(rule.u.partition.direction == SIMFAULTS_PART_ONEWAY);
    CHECK(rule.u.partition.mode == SIMFAULTS_PART_REJECT_ECONNRESET);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "PARTITION 200 900 *:16379 n3:16379 oneway reject_econnreset") == 0);

    /* HEAL round-trip. */
    CHECK(simfaults_parse_rule_line("HEAL 350 n1 n2:6379", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_HEAL);
    CHECK(rule.u.heal.at_ms == 350);
    CHECK(strcmp(rule.u.heal.src.node, "n1") == 0 && rule.u.heal.src.port == 0);
    CHECK(strcmp(rule.u.heal.dst.node, "n2") == 0 && rule.u.heal.dst.port == 6379);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "HEAL 350 n1 n2:6379") == 0);

    /* Invalid rules rejected cleanly. */
    CHECK(simfaults_parse_rule_line("PARTITION 500 500 n1 n2 symmetric blackhole", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PARTITION 100 200 n1 n2:0 symmetric blackhole", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PARTITION 100 200 n1 n2:65536 symmetric blackhole", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PARTITION 100 200 n1 :6379 symmetric blackhole", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PARTITION 100 200 n1 n2:63:79 symmetric blackhole", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PARTITION 100 200 n1 n2 bogus blackhole", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PARTITION 100 200 n1 n2 symmetric bogus", &rule) == -1);
    CHECK(simfaults_parse_rule_line("HEAL 100 n1", &rule) == -1);
    CHECK(simfaults_parse_rule_line("HEAL 100 n1 n2:0", &rule) == -1);

    printf("PASS: test_partitions (ctl PARTITION/HEAL parser & formatter)\n");
}

/* --------------------------------------------------------------------------
 * Background unshimmed peer thread helper (runs inside child before LD_PRELOAD
 * or in parent process). Here we run peer listeners in the PARENT process
 * (unshimmed!) and fork+exec the preloaded child against those real TCP sockets!
 * -------------------------------------------------------------------------- */

static int run_preloaded_child(const char *self_exe,
                               const char *so_path,
                               const char *case_name,
                               const char *cfg_path,
                               const char *live_path,
                               const char *trace_path,
                               const char *node_map,
                               const char *extra_env_k,
                               const char *extra_env_v) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(setenv("LD_PRELOAD", so_path, 1) == 0);
        CHECK(setenv("SIMFAULTS_NODE_ID", "n1", 1) == 0);
        CHECK(setenv("SIMFAULTS_ORIGIN_NS", "now", 1) == 0);
        if (node_map) {
            CHECK(setenv("SIMFAULTS_NODE_MAP", node_map, 1) == 0);
        } else {
            unsetenv("SIMFAULTS_NODE_MAP");
        }
        if (cfg_path) {
            CHECK(setenv("SIMFAULTS_CFG", cfg_path, 1) == 0);
        } else {
            unsetenv("SIMFAULTS_CFG");
        }
        if (live_path) {
            CHECK(setenv("SIMFAULTS_LIVE", live_path, 1) == 0);
        } else {
            unsetenv("SIMFAULTS_LIVE");
        }
        if (trace_path) {
            CHECK(setenv("SIMFAULTS_TRACE_FILE", trace_path, 1) == 0);
        } else {
            unsetenv("SIMFAULTS_TRACE_FILE");
        }
        if (extra_env_k && extra_env_v) {
            CHECK(setenv(extra_env_k, extra_env_v, 1) == 0);
        }
        execl(self_exe, self_exe, "--child", case_name, (char *)NULL);
        _exit(127);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -WTERMSIG(status);
}

/* --------------------------------------------------------------------------
 * Child test cases (executed under LD_PRELOAD=libsimfaults_preload.so)
 * -------------------------------------------------------------------------- */

static void child_symmetric_blackhole_and_heal(void) {
    uint16_t port = (uint16_t)strtoul(getenv("TEST_PORT_N2"), NULL, 10);
    const char *live_path = getenv("SIMFAULTS_LIVE");
    CHECK(live_path != NULL);

    int s = connect_tcp("127.0.0.1", "127.0.0.2", port, false);
    CHECK(s >= 0);

    /* Wait for parent to accept and push initial ping. */
    char buf[64];
    ssize_t n = recv(s, buf, 4, MSG_WAITALL);
    CHECK(n == 4 && memcmp(buf, "PING", 4) == 0);
    CHECK(send(s, "PONG", 4, 0) == 4);

    /* Parent now pushes "HEAL" payload into socket buffer; activate symmetric Blackhole! */
    append_file_str(live_path, "PARTITION 0 10000 n1 n2 symmetric blackhole\n");
    struct timespec nap = {0, 20 * 1000000L};
    nanosleep(&nap, NULL);

    set_nonblock(s, true);

    /* Non-blocking send & recv both return EAGAIN under symmetric Blackhole. */
    errno = 0;
    CHECK(send(s, "DROP", 4, 0) == -1 && errno == EAGAIN);
    errno = 0;
    CHECK(recv(s, buf, sizeof(buf), 0) == -1 && errno == EAGAIN);

    /* epoll_wait masks EPOLLIN|EPOLLOUT -> returns 0 on timeout. */
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLOUT;
    ev.data.fd = s;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0);
    struct epoll_event out_ev[4];
    CHECK(epoll_wait(ep, out_ev, 4, 30) == 0);
    CHECK(epoll_pwait(ep, out_ev, 4, 20, NULL) == 0);

    /* poll & ppoll mask POLLIN|POLLOUT -> return 0 on timeout. */
    struct pollfd pfd = {.fd = s, .events = POLLIN | POLLOUT, .revents = 0};
    CHECK(poll(&pfd, 1, 30) == 0 && pfd.revents == 0);
    struct timespec pto = {0, 20 * 1000000L};
    CHECK(ppoll(&pfd, 1, &pto, NULL) == 0 && pfd.revents == 0);

    /* select & pselect mask readfds|writefds -> return 0 on timeout. */
    fd_set rfds, wfds;
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    FD_SET(s, &rfds);
    FD_SET(s, &wfds);
    struct timeval stv = {0, 25000};
    CHECK(select(s + 1, &rfds, &wfds, NULL, &stv) == 0);
    CHECK(!FD_ISSET(s, &rfds) && !FD_ISSET(s, &wfds));

    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    FD_SET(s, &rfds);
    FD_SET(s, &wfds);
    struct timespec pst = {0, 20 * 1000000L};
    CHECK(pselect(s + 1, &rfds, &wfds, NULL, &pst, NULL) == 0);

    /* Blocking recv with SO_RCVTIMEO sleeps ~50ms and fails with EAGAIN. */
    set_nonblock(s, false);
    struct timeval rto = {0, 50000};
    CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &rto, sizeof(rto)) == 0);
    int64_t t0 = now_mono_ms();
    errno = 0;
    CHECK(recv(s, buf, 4, 0) == -1 && errno == EAGAIN);
    int64_t dt = now_mono_ms() - t0;
    CHECK(dt >= 35 && dt < 500);

#if defined(__GLIBC__)
    /* Binaries compiled with -D_FILE_OFFSET_BITS=64 (such as Valkey) call fcntl64()
     * for F_SETFL; verify toggling O_NONBLOCK via fcntl64() updates shim tracking. */
    set_nonblock(s, true);
    int fl64 = fcntl64(s, F_GETFL, 0);
    CHECK(fl64 >= 0 && (fl64 & O_NONBLOCK) != 0);
    CHECK(fcntl64(s, F_SETFL, fl64 & ~O_NONBLOCK) == 0);
    t0 = now_mono_ms();
    errno = 0;
    CHECK(recv(s, buf, 4, 0) == -1 && errno == EAGAIN);
    dt = now_mono_ms() - t0;
    CHECK(dt >= 35 && dt < 500);
#endif

    /* Live HEAL restores epoll/poll/recv immediately! */
    append_file_str(live_path, "HEAL 0 n1 n2\n");
    CHECK(epoll_wait(ep, out_ev, 4, 300) >= 1);
    CHECK((out_ev[0].events & (EPOLLIN | EPOLLOUT)) != 0);

    n = recv(s, buf, 4, MSG_WAITALL);
    CHECK(n == 4 && memcmp(buf, "HEAL", 4) == 0);
    CHECK(send(s, "DONE", 4, 0) == 4);

    close(ep);
    close(s);
}

static void child_oneway_asymmetric(void) {
    uint16_t port_n2 = (uint16_t)strtoul(getenv("TEST_PORT_N2"), NULL, 10);
    uint16_t port_n3 = (uint16_t)strtoul(getenv("TEST_PORT_N3"), NULL, 10);

    /* Config has:
     *   PARTITION 0 10000 n1 n2 oneway blackhole  (blocks OUTBOUND to n2, allows INBOUND from n2)
     *   PARTITION 0 10000 n3 n1 oneway blackhole  (blocks INBOUND from n3, allows OUTBOUND to n3)
     * Wait: connect() to n2 starts AFTER partition is active if start_ms == 0, so config starts at 80ms! */
    int s2 = connect_tcp("127.0.0.1", "127.0.0.2", port_n2, false);
    int s3 = connect_tcp("127.0.0.1", "127.0.0.3", port_n3, false);
    CHECK(s2 >= 0 && s3 >= 0);

    /* Wait until t >= 120ms so both oneway partitions are active. */
    struct timespec nap = {0, 120 * 1000000L};
    nanosleep(&nap, NULL);

    set_nonblock(s2, true);
    set_nonblock(s3, true);

    /* s2 (n1 -> n2 oneway): OUTBOUND blocked, INBOUND open! */
    errno = 0;
    CHECK(send(s2, "NOPE", 4, 0) == -1 && errno == EAGAIN);
    struct pollfd p2 = {.fd = s2, .events = POLLIN | POLLOUT, .revents = 0};
    CHECK(poll(&p2, 1, 200) == 1);
    CHECK((p2.revents & POLLIN) != 0 && (p2.revents & POLLOUT) == 0);
    char b2[8];
    CHECK(recv(s2, b2, 4, 0) == 4 && memcmp(b2, "IN_2", 4) == 0);

    /* s3 (n3 -> n1 oneway): INBOUND blocked, OUTBOUND open! */
    errno = 0;
    CHECK(recv(s3, b2, 4, 0) == -1 && errno == EAGAIN);
    struct pollfd p3 = {.fd = s3, .events = POLLIN | POLLOUT, .revents = 0};
    CHECK(poll(&p3, 1, 200) == 1);
    CHECK((p3.revents & POLLOUT) != 0 && (p3.revents & POLLIN) == 0);
    CHECK(send(s3, "OUT3", 4, 0) == 4);

    close(s2);
    close(s3);
}

static void child_port_selective(void) {
    uint16_t p_data = (uint16_t)strtoul(getenv("TEST_PORT_DATA"), NULL, 10);
    uint16_t p_bus = (uint16_t)strtoul(getenv("TEST_PORT_BUS"), NULL, 10);

    int s_data = connect_tcp("127.0.0.1", "127.0.0.2", p_data, false);
    int s_bus = connect_tcp("127.0.0.1", "127.0.0.2", p_bus, false);
    CHECK(s_data >= 0 && s_bus >= 0);

    /* Wait for partition on n2:<p_bus> (starts at 80ms). */
    struct timespec nap = {0, 120 * 1000000L};
    nanosleep(&nap, NULL);

    set_nonblock(s_data, true);
    set_nonblock(s_bus, true);

    /* Bus port is blocked in both directions. */
    char buf[8];
    errno = 0;
    CHECK(send(s_bus, "BUS!", 4, 0) == -1 && errno == EAGAIN);
    errno = 0;
    CHECK(recv(s_bus, buf, 4, 0) == -1 && errno == EAGAIN);
    struct pollfd pb = {.fd = s_bus, .events = POLLIN | POLLOUT, .revents = 0};
    CHECK(poll(&pb, 1, 30) == 0);

    /* Data port to the EXACT SAME peer IP (n2) remains 100% open! */
    CHECK(send(s_data, "DATA", 4, 0) == 4);
    struct pollfd pd = {.fd = s_data, .events = POLLIN, .revents = 0};
    CHECK(poll(&pd, 1, 500) == 1 && (pd.revents & POLLIN) != 0);
    CHECK(recv(s_data, buf, 4, 0) == 4 && memcmp(buf, "OKAY", 4) == 0);

    close(s_data);
    close(s_bus);
}

static void child_reject_econnreset_and_fd_reuse(void) {
    uint16_t p_n2 = (uint16_t)strtoul(getenv("TEST_PORT_N2"), NULL, 10);
    uint16_t p_sd = (uint16_t)strtoul(getenv("TEST_PORT_SIMDISK"), NULL, 10);
    uint16_t p_lo = (uint16_t)strtoul(getenv("TEST_PORT_UNMAPPED_LO"), NULL, 10);

    /* Connect before wildcard RejectEconnreset starts at 80ms. */
    int s2 = connect_tcp("127.0.0.1", "127.0.0.2", p_n2, false);
    CHECK(s2 >= 0);
    struct timespec nap = {0, 120 * 1000000L};
    nanosleep(&nap, NULL);

    /* Existing socket to n2 immediately gets ECONNRESET and EPOLLERR|EPOLLHUP / POLLERR. */
    char buf[8];
    errno = 0;
    CHECK(send(s2, "X", 1, 0) == -1 && errno == ECONNRESET);
    errno = 0;
    CHECK(recv(s2, buf, 1, 0) == -1 && errno == ECONNRESET);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN, .data = {.fd = s2}};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, s2, &ev) == 0);
    struct epoll_event out;
    CHECK(epoll_wait(ep, &out, 1, 50) == 1 && (out.events & EPOLLERR) != 0);
    close(ep);

    struct pollfd pfd = {.fd = s2, .events = POLLIN, .revents = 0};
    CHECK(poll(&pfd, 1, 50) == 1 && (pfd.revents & POLLERR) != 0);

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s2, &rfds);
    struct timeval stv = {0, 50000};
    CHECK(select(s2 + 1, &rfds, NULL, NULL, &stv) == 1 && FD_ISSET(s2, &rfds));

    /* Fresh connect to n2 fails immediately with ECONNRESET. */
    errno = 0;
    CHECK(connect_tcp("127.0.0.1", "127.0.0.2", p_n2, false) == -1 && errno == ECONNRESET);

    /* Exemptions: simdisk (127.0.0.100) and unmapped loopback (127.0.0.99) bypass wildcard "*"! */
    int s_sd = connect_tcp("127.0.0.1", "127.0.0.100", p_sd, false);
    CHECK(s_sd >= 0);
    CHECK(send(s_sd, "DISK", 4, 0) == 4);
    CHECK(recv(s_sd, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "DOK!", 4) == 0);
    close(s_sd);

    int s_lo = connect_tcp("127.0.0.1", "127.0.0.99", p_lo, false);
    CHECK(s_lo >= 0);
    CHECK(send(s_lo, "LOOP", 4, 0) == 4);
    CHECK(recv(s_lo, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "LOK!", 4) == 0);
    close(s_lo);

    /* FD reuse hygiene: close partitioned socket s2, reuse exact FD number with pipe(). */
    int old_fd = s2;
    CHECK(close(s2) == 0);
    int pfds[2] = {-1, -1};
    CHECK(pipe(pfds) == 0);
    CHECK(pfds[0] == old_fd || pfds[1] == old_fd);
    CHECK(write(pfds[1], "PIPE", 4) == 4);
    CHECK(read(pfds[0], buf, 4) == 4 && memcmp(buf, "PIPE", 4) == 0);
    close(pfds[0]);
    close(pfds[1]);
}

static void child_nonblock_connect_blackhole_heal(void) {
    uint16_t p_n2 = (uint16_t)strtoul(getenv("TEST_PORT_N2"), NULL, 10);
    const char *live_path = getenv("SIMFAULTS_LIVE");
    CHECK(live_path != NULL);

    /* Non-blocking connect while symmetric Blackhole [0, 10000] is active returns EINPROGRESS
     * and stays un-writable in poll() until HEAL arrives. */
    int s = connect_tcp("127.0.0.1", "127.0.0.2", p_n2, true);
    CHECK(s >= 0);
    struct pollfd pfd = {.fd = s, .events = POLLOUT, .revents = 0};
    CHECK(poll(&pfd, 1, 40) == 0);

    append_file_str(live_path, "HEAL 0 n1 n2\n");
    CHECK(poll(&pfd, 1, 500) == 1 && (pfd.revents & POLLOUT) != 0);
    set_nonblock(s, false);
    CHECK(send(s, "CONN", 4, 0) == 4);
    char buf[8];
    CHECK(recv(s, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "ACK!", 4) == 0);
    close(s);
}

/* --------------------------------------------------------------------------
 * Parent-side peer responder threads (run unshimmed in parent test runner)
 * -------------------------------------------------------------------------- */

struct peerTask {
    int listen_fd;
    const char *mode;
};

static void *peer_thread_fn(void *arg) {
    struct peerTask *t = (struct peerTask *)arg;
    int c = accept(t->listen_fd, NULL, NULL);
    if (c < 0) return NULL;
    char buf[16];
    if (strcmp(t->mode, "sym_bh") == 0) {
        CHECK(send(c, "PING", 4, 0) == 4);
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "PONG", 4) == 0);
        /* Immediately buffer "HEAL" so it sits in kernel rx queue during Blackhole! */
        CHECK(send(c, "HEAL", 4, 0) == 4);
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "DONE", 4) == 0);
    } else if (strcmp(t->mode, "oneway_n2") == 0) {
        CHECK(send(c, "IN_2", 4, 0) == 4);
    } else if (strcmp(t->mode, "oneway_n3") == 0) {
        CHECK(send(c, "BLK3", 4, 0) == 4);
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "OUT3", 4) == 0);
    } else if (strcmp(t->mode, "port_data") == 0) {
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "DATA", 4) == 0);
        CHECK(send(c, "OKAY", 4, 0) == 4);
    } else if (strcmp(t->mode, "port_bus") == 0) {
        CHECK(send(c, "B_IN", 4, 0) == 4);
    } else if (strcmp(t->mode, "hold_open") == 0) {
        /* Wait until peer closes. */
        (void)recv(c, buf, sizeof(buf), 0);
    } else if (strcmp(t->mode, "echo_disk") == 0) {
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "DISK", 4) == 0);
        CHECK(send(c, "DOK!", 4, 0) == 4);
    } else if (strcmp(t->mode, "echo_loop") == 0) {
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "LOOP", 4) == 0);
        CHECK(send(c, "LOK!", 4, 0) == 4);
    } else if (strcmp(t->mode, "nb_connect") == 0) {
        CHECK(recv(c, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "CONN", 4) == 0);
        CHECK(send(c, "ACK!", 4, 0) == 4);
    }
    close(c);
    return NULL;
}

static void run_all_tests(const char *self_exe, const char *so_path) {
    test_ctl_partition_parsers();

    char tmpdir[] = "/tmp/valkey_dst_test_part_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);

    const char *node_map = "n1=127.0.0.1,n2=127.0.0.2,n3=127.0.0.3,simdisk=127.0.0.100";

    /* 2. Strict unknown endpoint _exit(2) in PARTITION and HEAL rules. */
    {
        char cfg[PATH_MAX];
        snprintf(cfg, sizeof(cfg), "%s/bad_part.cfg", tmpdir);
        write_file_str(cfg, "PARTITION 0 5000 n1 bogus_node symmetric blackhole\n");
        int rc = run_preloaded_child(self_exe, so_path, "noop", cfg, NULL, NULL, node_map, NULL, NULL);
        CHECK(rc == 2);

        snprintf(cfg, sizeof(cfg), "%s/bad_heal.cfg", tmpdir);
        write_file_str(cfg, "HEAL 100 n1 bogus_node\n");
        rc = run_preloaded_child(self_exe, so_path, "noop", cfg, NULL, NULL, node_map, NULL, NULL);
        CHECK(rc == 2);
        printf("PASS: test_partitions (strict _exit(2) on unknown PARTITION/HEAL endpoints)\n");
    }

    /* 3. Symmetric Blackhole across epoll/poll/ppoll/select/pselect/SO_RCVTIMEO + live HEAL + trace. */
    {
        uint16_t p_n2 = 0;
        int l_n2 = listen_tcp("127.0.0.2", &p_n2);
        struct peerTask task = {.listen_fd = l_n2, .mode = "sym_bh"};
        pthread_t th;
        CHECK(pthread_create(&th, NULL, peer_thread_fn, &task) == 0);

        char live[PATH_MAX], trace[PATH_MAX], pstr[16];
        snprintf(live, sizeof(live), "%s/sym.live", tmpdir);
        snprintf(trace, sizeof(trace), "%s/sym.trace.jsonl", tmpdir);
        snprintf(pstr, sizeof(pstr), "%" PRIu16, p_n2);
        write_file_str(live, "");

        int rc = run_preloaded_child(self_exe, so_path, "sym_bh", NULL, live, trace, node_map, "TEST_PORT_N2", pstr);
        CHECK(rc == 0);
        CHECK(pthread_join(th, NULL) == 0);
        close(l_n2);

        char tbuf[4096];
        CHECK(read_file_str(trace, tbuf, sizeof(tbuf)) > 0);
        CHECK(strstr(tbuf, "\"event\":\"partition_apply\"") != NULL);
        CHECK(strstr(tbuf, "\"event\":\"partition_heal\"") != NULL);
        CHECK(strstr(tbuf, "\"mode\":\"blackhole\"") != NULL);
        CHECK(strstr(tbuf, "\"direction\":\"symmetric\"") != NULL);
        printf("PASS: test_partitions (symmetric blackhole across epoll/poll/select/SO_RCVTIMEO + live HEAL + trace)\n");
    }

    /* 4. Asymmetric (oneway) outbound-only and inbound-only partitions. */
    {
        uint16_t p_n2 = 0, p_n3 = 0;
        int l_n2 = listen_tcp("127.0.0.2", &p_n2);
        int l_n3 = listen_tcp("127.0.0.3", &p_n3);
        struct peerTask t2 = {.listen_fd = l_n2, .mode = "oneway_n2"};
        struct peerTask t3 = {.listen_fd = l_n3, .mode = "oneway_n3"};
        pthread_t th2, th3;
        CHECK(pthread_create(&th2, NULL, peer_thread_fn, &t2) == 0);
        CHECK(pthread_create(&th3, NULL, peer_thread_fn, &t3) == 0);

        char cfg[PATH_MAX], s2[16], s3[16];
        snprintf(cfg, sizeof(cfg), "%s/oneway.cfg", tmpdir);
        write_file_str(cfg, "PARTITION 80 10000 n1 n2 oneway blackhole\nPARTITION 80 10000 n3 n1 oneway blackhole\n");
        snprintf(s2, sizeof(s2), "%" PRIu16, p_n2);
        snprintf(s3, sizeof(s3), "%" PRIu16, p_n3);
        CHECK(setenv("TEST_PORT_N2", s2, 1) == 0);

        int rc = run_preloaded_child(self_exe, so_path, "oneway", cfg, NULL, NULL, node_map, "TEST_PORT_N3", s3);
        CHECK(rc == 0);
        CHECK(pthread_join(th2, NULL) == 0);
        CHECK(pthread_join(th3, NULL) == 0);
        close(l_n2);
        close(l_n3);
        printf("PASS: test_partitions (asymmetric oneway outbound-only & inbound-only partitions)\n");
    }

    /* 5. Port-selective partition (data port open while cluster-bus port to same peer is blocked). */
    {
        uint16_t p_data = 0, p_bus = 0;
        int l_data = listen_tcp("127.0.0.2", &p_data);
        int l_bus = listen_tcp("127.0.0.2", &p_bus);
        struct peerTask td = {.listen_fd = l_data, .mode = "port_data"};
        struct peerTask tb = {.listen_fd = l_bus, .mode = "port_bus"};
        pthread_t thd, thb;
        CHECK(pthread_create(&thd, NULL, peer_thread_fn, &td) == 0);
        CHECK(pthread_create(&thb, NULL, peer_thread_fn, &tb) == 0);

        char cfg[PATH_MAX], cfg_txt[256], sd[16], sb[16], trace[PATH_MAX];
        snprintf(cfg, sizeof(cfg), "%s/port.cfg", tmpdir);
        snprintf(trace, sizeof(trace), "%s/port.trace.jsonl", tmpdir);
        snprintf(cfg_txt, sizeof(cfg_txt), "PARTITION 80 10000 n1 n2:%" PRIu16 " symmetric blackhole\n", p_bus);
        write_file_str(cfg, cfg_txt);
        snprintf(sd, sizeof(sd), "%" PRIu16, p_data);
        snprintf(sb, sizeof(sb), "%" PRIu16, p_bus);
        CHECK(setenv("TEST_PORT_DATA", sd, 1) == 0);

        int rc = run_preloaded_child(self_exe, so_path, "port_sel", cfg, NULL, trace, node_map, "TEST_PORT_BUS", sb);
        CHECK(rc == 0);
        CHECK(pthread_join(thd, NULL) == 0);
        CHECK(pthread_join(thb, NULL) == 0);
        close(l_data);
        close(l_bus);

        char tbuf[4096], port_needle[32];
        CHECK(read_file_str(trace, tbuf, sizeof(tbuf)) > 0);
        snprintf(port_needle, sizeof(port_needle), "\"port\":%" PRIu16, p_bus);
        CHECK(strstr(tbuf, port_needle) != NULL);
        printf("PASS: test_partitions (port-selective partition & trace port field)\n");
    }

    /* 6. RejectEconnreset + simdisk/loopback exemptions + FD reuse hygiene. */
    {
        uint16_t p_n2 = 0, p_sd = 0, p_lo = 0;
        int l_n2 = listen_tcp("127.0.0.2", &p_n2);
        int l_sd = listen_tcp("127.0.0.100", &p_sd);
        int l_lo = listen_tcp("127.0.0.99", &p_lo);
        struct peerTask t2 = {.listen_fd = l_n2, .mode = "hold_open"};
        struct peerTask tsd = {.listen_fd = l_sd, .mode = "echo_disk"};
        struct peerTask tlo = {.listen_fd = l_lo, .mode = "echo_loop"};
        pthread_t th2, thsd, thlo;
        CHECK(pthread_create(&th2, NULL, peer_thread_fn, &t2) == 0);
        CHECK(pthread_create(&thsd, NULL, peer_thread_fn, &tsd) == 0);
        CHECK(pthread_create(&thlo, NULL, peer_thread_fn, &tlo) == 0);

        char cfg[PATH_MAX], s2[16], ssd[16], slo[16];
        snprintf(cfg, sizeof(cfg), "%s/reset.cfg", tmpdir);
        write_file_str(cfg, "PARTITION 80 10000 n1 * symmetric reject_econnreset\n");
        snprintf(s2, sizeof(s2), "%" PRIu16, p_n2);
        snprintf(ssd, sizeof(ssd), "%" PRIu16, p_sd);
        snprintf(slo, sizeof(slo), "%" PRIu16, p_lo);
        CHECK(setenv("TEST_PORT_N2", s2, 1) == 0);
        CHECK(setenv("TEST_PORT_SIMDISK", ssd, 1) == 0);

        int rc = run_preloaded_child(self_exe, so_path, "reset_reuse", cfg, NULL, NULL, node_map, "TEST_PORT_UNMAPPED_LO", slo);
        CHECK(rc == 0);
        CHECK(pthread_join(th2, NULL) == 0);
        CHECK(pthread_join(thsd, NULL) == 0);
        CHECK(pthread_join(thlo, NULL) == 0);
        close(l_n2);
        close(l_sd);
        close(l_lo);
        printf("PASS: test_partitions (RejectEconnreset, simdisk/loopback exemptions, and FD reuse)\n");
    }

    /* 7. Non-blocking connect() Blackhole + live HEAL completion. */
    {
        uint16_t p_n2 = 0;
        int l_n2 = listen_tcp("127.0.0.2", &p_n2);
        struct peerTask t2 = {.listen_fd = l_n2, .mode = "nb_connect"};
        pthread_t th2;
        CHECK(pthread_create(&th2, NULL, peer_thread_fn, &t2) == 0);

        char cfg[PATH_MAX], live[PATH_MAX], s2[16];
        snprintf(cfg, sizeof(cfg), "%s/nb_conn.cfg", tmpdir);
        snprintf(live, sizeof(live), "%s/nb_conn.live", tmpdir);
        write_file_str(cfg, "PARTITION 0 10000 n1 n2 symmetric blackhole\n");
        write_file_str(live, "");
        snprintf(s2, sizeof(s2), "%" PRIu16, p_n2);

        int rc = run_preloaded_child(self_exe, so_path, "nb_conn", cfg, live, NULL, node_map, "TEST_PORT_N2", s2);
        CHECK(rc == 0);
        CHECK(pthread_join(th2, NULL) == 0);
        close(l_n2);
        printf("PASS: test_partitions (non-blocking connect() blackhole + live HEAL completion)\n");
    }

    /* Cleanup temp directory files. */
    char cmd[PATH_MAX + 32];
    snprintf(cmd, sizeof(cmd), "%s/bad_part.cfg", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/bad_heal.cfg", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/sym.live", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/sym.trace.jsonl", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/oneway.cfg", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/port.cfg", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/port.trace.jsonl", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/reset.cfg", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/nb_conn.cfg", tmpdir);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/nb_conn.live", tmpdir);
    unlink(cmd);
    rmdir(tmpdir);
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--child") == 0) {
        if (strcmp(argv[2], "noop") == 0) return 0;
        if (strcmp(argv[2], "sym_bh") == 0) {
            child_symmetric_blackhole_and_heal();
            return 0;
        }
        if (strcmp(argv[2], "oneway") == 0) {
            child_oneway_asymmetric();
            return 0;
        }
        if (strcmp(argv[2], "port_sel") == 0) {
            child_port_selective();
            return 0;
        }
        if (strcmp(argv[2], "reset_reuse") == 0) {
            child_reject_econnreset_and_fd_reuse();
            return 0;
        }
        if (strcmp(argv[2], "nb_conn") == 0) {
            child_nonblock_connect_blackhole_heal();
            return 0;
        }
        fprintf(stderr, "unknown child case: %s\n", argv[2]);
        return 1;
    }

    char self_exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    CHECK(n > 0);
    self_exe[n] = '\0';

    char exe_copy[PATH_MAX];
    snprintf(exe_copy, sizeof(exe_copy), "%s", self_exe);
    char *dir = dirname(exe_copy);
    char so_path[PATH_MAX];
    snprintf(so_path, sizeof(so_path), "%s/libsimfaults_preload.so", dir);
    CHECK(access(so_path, R_OK) == 0);

    run_all_tests(self_exe, so_path);
    return 0;
}
