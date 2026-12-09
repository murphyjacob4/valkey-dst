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
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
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

static int64_t ts_ms(const struct timespec *ts) {
    return (int64_t)ts->tv_sec * 1000LL + (int64_t)(ts->tv_nsec / 1000000L);
}

static int64_t now_mono_ms(void) {
    struct timespec ts = {0, 0};
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return ts_ms(&ts);
}

static int64_t now_rt_ms(void) {
    struct timespec ts = {0, 0};
    CHECK(clock_gettime(CLOCK_REALTIME, &ts) == 0);
    return ts_ms(&ts);
}

static void write_file_str(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    size_t len = strlen(content);
    ssize_t n = write(fd, content, len);
    CHECK(n == (ssize_t)len);
    CHECK(close(fd) == 0);
}

static void append_file_str(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    size_t len = strlen(content);
    ssize_t n = write(fd, content, len);
    CHECK(n == (ssize_t)len);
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

static int count_substr(const char *haystack, const char *needle) {
    int count = 0;
    size_t nlen = strlen(needle);
    const char *p = haystack;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += nlen;
    }
    return count;
}

/* --------------------------------------------------------------------------
 * Direct unit tests for simfaults_ctl.h
 * -------------------------------------------------------------------------- */

static void test_ctl_parsers(void) {
    SimfaultsRule rule;
    char fmt[256];

    /* Comments and blank lines return 0. */
    CHECK(simfaults_parse_rule_line("", &rule) == 0 && rule.kind == SIMFAULTS_RULE_NONE);
    CHECK(simfaults_parse_rule_line("   \t  # comment\n", &rule) == 0 && rule.kind == SIMFAULTS_RULE_NONE);

    /* CLOCK_SET round-trip. */
    CHECK(simfaults_parse_rule_line("CLOCK_SET 50 1000000 # trailing\n", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_CLOCK_SET);
    CHECK(rule.u.clock_set.at_ms == 50);
    CHECK(rule.u.clock_set.wall_ms == 1000000);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "CLOCK_SET 50 1000000") == 0);

    /* CLOCK_STEP round-trip. */
    CHECK(simfaults_parse_rule_line("CLOCK_STEP 120 -500000 both\r\n", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_CLOCK_STEP);
    CHECK(rule.u.clock_step.at_ms == 120);
    CHECK(rule.u.clock_step.delta_us == -500000);
    CHECK(rule.u.clock_step.clock == SIMFAULTS_CLOCK_BOTH);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "CLOCK_STEP 120 -500000 both") == 0);

    /* CLOCK_SKEW round-trip. */
    CHECK(simfaults_parse_rule_line("CLOCK_SKEW 100 300 50000 realtime", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_CLOCK_SKEW);
    CHECK(rule.u.clock_skew.start_ms == 100);
    CHECK(rule.u.clock_skew.end_ms == 300);
    CHECK(rule.u.clock_skew.ppm == 50000);
    CHECK(rule.u.clock_skew.clock == SIMFAULTS_CLOCK_REALTIME);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "CLOCK_SKEW 100 300 50000 realtime") == 0);

    /* PAUSE round-trip. */
    CHECK(simfaults_parse_rule_line("PAUSE 50 150 1", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_PAUSE);
    CHECK(rule.u.pause.start_ms == 50);
    CHECK(rule.u.pause.end_ms == 150);
    CHECK(rule.u.pause.freeze_monotonic == true);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "PAUSE 50 150 1") == 0);

    /* SOCK_IO_FAULT & SOCK_IO_CLEAR round-trips. */
    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 100 500 short_write 3 16", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_SOCK_IO_FAULT);
    CHECK(rule.u.sock_io_fault.start_ms == 100);
    CHECK(rule.u.sock_io_fault.duration_ms == 500);
    CHECK(rule.u.sock_io_fault.mode == SIMFAULTS_SOCK_IO_SHORT_WRITE);
    CHECK(rule.u.sock_io_fault.every_n == 3);
    CHECK(rule.u.sock_io_fault.short_bytes == 16);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "SOCK_IO_FAULT 100 500 short_write 3 16") == 0);

    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 200 1000 eagain 2 0", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_SOCK_IO_FAULT && rule.u.sock_io_fault.mode == SIMFAULTS_SOCK_IO_EAGAIN &&
          rule.u.sock_io_fault.every_n == 2 && rule.u.sock_io_fault.short_bytes == 0);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "SOCK_IO_FAULT 200 1000 eagain 2 0") == 0);

    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 250 750 econnreset 4", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_SOCK_IO_FAULT && rule.u.sock_io_fault.mode == SIMFAULTS_SOCK_IO_ECONNRESET &&
          rule.u.sock_io_fault.every_n == 4 && rule.u.sock_io_fault.short_bytes == 0);

    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 300 400 epipe 1 0", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_SOCK_IO_FAULT && rule.u.sock_io_fault.mode == SIMFAULTS_SOCK_IO_EPIPE);

    CHECK(simfaults_parse_rule_line("SOCK_IO_CLEAR 450", &rule) == 1);
    CHECK(rule.kind == SIMFAULTS_RULE_SOCK_IO_CLEAR && rule.u.sock_io_clear.at_ms == 450);
    CHECK(simfaults_format_rule_line(&rule, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "SOCK_IO_CLEAR 450") == 0);

    /* Invalid rules rejected. */
    CHECK(simfaults_parse_rule_line("CLOCK_SET -1 1000", &rule) == -1);
    CHECK(simfaults_parse_rule_line("CLOCK_STEP 10 20 bogus", &rule) == -1);
    CHECK(simfaults_parse_rule_line("CLOCK_SKEW 100 100 10 realtime", &rule) == -1);
    CHECK(simfaults_parse_rule_line("CLOCK_SKEW 100 200 -500001 realtime", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PAUSE 100 50 1", &rule) == -1);
    CHECK(simfaults_parse_rule_line("PAUSE 50 100 2", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 100 0 short_write 1 8", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 100 500 short_write 0 8", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 100 500 short_write 1 0", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 100 500 short_write 1", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_FAULT 100 500 bogus 1 0", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_CLEAR", &rule) == -1);
    CHECK(simfaults_parse_rule_line("SOCK_IO_CLEAR 10 20", &rule) == -1);
    CHECK(simfaults_parse_rule_line("UNKNOWN 1 2 3", &rule) == -1);

    /* Supervisor directives round-trip. */
    SimfaultsSupCmd sup;
    CHECK(simfaults_parse_sup_line("  # comment", &sup) == 0 && sup.kind == SIMFAULTS_SUP_NONE);

    CHECK(simfaults_parse_sup_line("CRASH 5000", &sup) == 1);
    CHECK(sup.kind == SIMFAULTS_SUP_CRASH && sup.at_ms == 5000 && sup.target_boot_id == 0 && !sup.has_restart_delay);
    CHECK(simfaults_format_sup_line(&sup, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "CRASH 5000") == 0);

    CHECK(simfaults_parse_sup_line("CRASH 5000 2", &sup) == 1);
    CHECK(sup.kind == SIMFAULTS_SUP_CRASH && sup.at_ms == 5000 && sup.target_boot_id == 2 && !sup.has_restart_delay);
    CHECK(simfaults_format_sup_line(&sup, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "CRASH 5000 2") == 0);

    CHECK(simfaults_parse_sup_line("CRASH 5000 2 250", &sup) == 1);
    CHECK(sup.kind == SIMFAULTS_SUP_CRASH && sup.at_ms == 5000 && sup.target_boot_id == 2 &&
          sup.has_restart_delay && sup.restart_delay_ms == 250);
    CHECK(simfaults_format_sup_line(&sup, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "CRASH 5000 2 250") == 0);

    CHECK(simfaults_parse_sup_line("RESTART 6000", &sup) == 1);
    CHECK(sup.kind == SIMFAULTS_SUP_RESTART && sup.at_ms == 6000);
    CHECK(simfaults_format_sup_line(&sup, fmt, sizeof(fmt)) > 0);
    CHECK(strcmp(fmt, "RESTART 6000") == 0);

    CHECK(simfaults_parse_sup_line("CRASH", &sup) == -1);
    CHECK(simfaults_parse_sup_line("RESTART 100 extra", &sup) == -1);

    /* Node map parsing & strict endpoint resolution. */
    SimfaultsNodeMap map;
    CHECK(simfaults_parse_node_map("n1=11.0.0.1,n2=11.0.0.2,client=11.0.0.10", &map) == 0);
    CHECK(map.count == 3);

    uint32_t ip = 0;
    bool wild = false;
    CHECK(simfaults_resolve_endpoint(&map, "*", &ip, &wild) == 0 && wild && ip == 0);

    struct in_addr expected;
    CHECK(inet_pton(AF_INET, "11.0.0.1", &expected) == 1);
    CHECK(simfaults_resolve_endpoint(&map, "n1", &ip, &wild) == 0 && !wild && ip == expected.s_addr);

    CHECK(inet_pton(AF_INET, "11.0.0.99", &expected) == 1);
    CHECK(simfaults_resolve_endpoint(&map, "11.0.0.99", &ip, &wild) == 0 && !wild && ip == expected.s_addr);

    CHECK(simfaults_resolve_endpoint(&map, "unknown_node", &ip, &wild) == -1);
    CHECK(simfaults_resolve_endpoint(&map, "0.0.0.0", &ip, &wild) == -1);

    CHECK(simfaults_parse_node_map("*=11.0.0.1", &map) == -1);
    CHECK(simfaults_parse_node_map("n1=0.0.0.0", &map) == -1);
    CHECK(simfaults_parse_node_map("n1=11.0.0.1,n1=11.0.0.2", &map) == -1);
    CHECK(simfaults_parse_node_map("n1=notanip", &map) == -1);
    CHECK(simfaults_parse_node_map("n1=11.0.0.1,", &map) == -1);

    /* Origin parsing. */
    int64_t orig = 0;
    CHECK(simfaults_parse_origin_ns(NULL, 12345, &orig) == 0 && orig == SIMFAULTS_DEFAULT_ORIGIN_NS);
    CHECK(simfaults_parse_origin_ns("", 12345, &orig) == 0 && orig == SIMFAULTS_DEFAULT_ORIGIN_NS);
    CHECK(simfaults_parse_origin_ns("now", 12345, &orig) == 0 && orig == 12345);
    CHECK(simfaults_parse_origin_ns("0", 12345, &orig) == 0 && orig == 0);
    CHECK(simfaults_parse_origin_ns("invalid", 12345, &orig) == -1);

    printf("PASS: test_simfaults (ctl header unit tests)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 1: SIMFAULTS_FIXED_REALTIME_MS=1000
 * -------------------------------------------------------------------------- */

static void child_fixed_realtime(void) {
    struct timespec ts = {0, 0};
    struct timeval tv = {0, 0};
    time_t t = 0;

    int64_t m0 = now_mono_ms();

    for (int iter = 0; iter < 2; iter++) {
        CHECK(clock_gettime(CLOCK_REALTIME, &ts) == 0);
        CHECK(ts.tv_sec == 1 && ts.tv_nsec == 0);

#ifdef CLOCK_REALTIME_COARSE
        CHECK(clock_gettime(CLOCK_REALTIME_COARSE, &ts) == 0);
        CHECK(ts.tv_sec == 1 && ts.tv_nsec == 0);
#endif

        CHECK(gettimeofday(&tv, NULL) == 0);
        CHECK(tv.tv_sec == 1 && tv.tv_usec == 0);

        t = 0;
        CHECK(time(&t) == 1 && t == 1);

        CHECK(timespec_get(&ts, TIME_UTC) == TIME_UTC);
        CHECK(ts.tv_sec == 1 && ts.tv_nsec == 0);

#ifdef SYS_clock_gettime
        memset(&ts, 0, sizeof(ts));
        CHECK(syscall(SYS_clock_gettime, CLOCK_REALTIME, &ts) == 0);
        CHECK(ts.tv_sec == 1 && ts.tv_nsec == 0);
#endif
#ifdef SYS_gettimeofday
        memset(&tv, 0, sizeof(tv));
        CHECK(syscall(SYS_gettimeofday, &tv, NULL) == 0);
        CHECK(tv.tv_sec == 1 && tv.tv_usec == 0);
#endif
#ifdef SYS_time
        t = 0;
        CHECK(syscall(SYS_time, &t) == 1 && t == 1);
#endif

        if (iter == 0) {
            struct timespec req = {0, 35 * 1000000L};
            CHECK(nanosleep(&req, NULL) == 0);
        }
    }

    int64_t m1 = now_mono_ms();
    CHECK(m1 - m0 >= 25);

    /* CLOCK_REALTIME condvar timedwait under pinned realtime still waits relative delta. */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    struct timespec abs_ts = {1, 45 * 1000000L}; /* fixed_rt (1.000s) + 45ms */
    int64_t c0 = now_mono_ms();
    CHECK(pthread_mutex_lock(&mu) == 0);
    int rc = pthread_cond_timedwait(&cv, &mu, &abs_ts);
    CHECK(pthread_mutex_unlock(&mu) == 0);
    int64_t c1 = now_mono_ms();
    CHECK(rc == ETIMEDOUT);
    CHECK(c1 - c0 >= 35 && c1 - c0 < 500);

    printf("PASS: test_simfaults (SIMFAULTS_FIXED_REALTIME_MS=1000)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 2: CLOCK_SET + CLOCK_SKEW + CLOCK_STEP math
 * -------------------------------------------------------------------------- */

static void child_clock_math(void) {
    /* Config:
     *   CLOCK_SET 0 1000000
     *   CLOCK_SKEW 0 100 500000 realtime
     *   CLOCK_STEP 130 2000000 both
     *   CLOCK_STEP 170 -500000 realtime
     */
    int64_t m0 = now_mono_ms();
    int64_t r0 = now_rt_ms();
    CHECK(r0 >= 1000000 && r0 < 1000060);

    /* Advance past end of 100ms skew window (into [100ms, 130ms)). */
    struct timespec req1 = {0, 108 * 1000000L};
    CHECK(nanosleep(&req1, NULL) == 0);

    int64_t m1 = now_mono_ms();
    int64_t r1 = now_rt_ms();
    int64_t diff1 = r1 - (m1 - m0);
    /* Expected: 1000000 + 50ms skew = 1000050ms (invariant to scheduler wakeup). */
    CHECK(diff1 >= 1000040 && diff1 <= 1000065);

    /* Wait past 130ms so CLOCK_STEP (+2.0s on both) fires. */
    struct timespec req2 = {0, 35 * 1000000L};
    CHECK(nanosleep(&req2, NULL) == 0);

    int64_t m2 = now_mono_ms();
    int64_t r2 = now_rt_ms();
    CHECK(m2 - m0 >= 2100);
    CHECK(r2 >= 1002150);
    int64_t diff2 = r2 - (m2 - m0);
    CHECK(diff2 >= 1000040 && diff2 <= 1000065);

    /* Wait past 170ms (45ms more) so CLOCK_STEP (-0.5s realtime only) fires. */
    struct timespec req3 = {0, 50 * 1000000L};
    CHECK(nanosleep(&req3, NULL) == 0);

    int64_t m3 = now_mono_ms();
    int64_t r3 = now_rt_ms();
    int64_t diff3 = r3 - (m3 - m0);
    /* Realtime stepped -500ms relative to monotonic: 1000050 - 500 = 999550ms. */
    CHECK(diff3 >= 999540 && diff3 <= 999565);

    /* Wait past 280ms so negative CLOCK_SKEW (200..280ms, -500000 ppm -> -40ms) finishes. */
    struct timespec req4 = {0, 110 * 1000000L};
    CHECK(nanosleep(&req4, NULL) == 0);

    int64_t m4 = now_mono_ms();
    int64_t r4 = now_rt_ms();
    int64_t diff4 = r4 - (m4 - m0);
    /* Expected: 999550 - 40 = 999510ms. */
    CHECK(diff4 >= 999500 && diff4 <= 999525);

    printf("PASS: test_simfaults (CLOCK_SET/CLOCK_SKEW/CLOCK_STEP math)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 3: pthread_cond_timedwait (CLOCK_REALTIME + CLOCK_MONOTONIC)
 * -------------------------------------------------------------------------- */

struct signalArgs {
    pthread_mutex_t *mu;
    pthread_cond_t *cv;
    bool *ready;
    long delay_ms;
};

static void *signal_thread_fn(void *arg) {
    struct signalArgs *sa = (struct signalArgs *)arg;
    struct timespec req = {0, sa->delay_ms * 1000000L};
    (void)nanosleep(&req, NULL);
    pthread_mutex_lock(sa->mu);
    *sa->ready = true;
    pthread_cond_signal(sa->cv);
    pthread_mutex_unlock(sa->mu);
    return NULL;
}

static void child_condvar_clocks(void) {
    /* Config:
     *   CLOCK_SET 0 1000000            (year 1970 + 1000s, far behind host 2026)
     *   CLOCK_STEP 0 5000000 monotonic (+5s ahead of real CLOCK_MONOTONIC)
     */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    /* 1. CLOCK_REALTIME condvar (timeout). */
    pthread_cond_t cv_rt;
    CHECK(pthread_cond_init(&cv_rt, NULL) == 0);

    struct timespec rt_now = {0, 0};
    CHECK(clock_gettime(CLOCK_REALTIME, &rt_now) == 0);
    CHECK(rt_now.tv_sec >= 1000 && rt_now.tv_sec < 1010);
    struct timespec rt_abs = rt_now;
    rt_abs.tv_nsec += 60 * 1000000L;
    if (rt_abs.tv_nsec >= 1000000000L) {
        rt_abs.tv_sec += 1;
        rt_abs.tv_nsec -= 1000000000L;
    }

    int64_t t0 = now_mono_ms();
    CHECK(pthread_mutex_lock(&mu) == 0);
    int rc = pthread_cond_timedwait(&cv_rt, &mu, &rt_abs);
    CHECK(pthread_mutex_unlock(&mu) == 0);
    int64_t t1 = now_mono_ms();
    CHECK(rc == ETIMEDOUT);
    CHECK(t1 - t0 >= 45 && t1 - t0 < 500);

    /* 2. CLOCK_MONOTONIC condvar (timeout: must wait ~60ms, NOT 5.06s!). */
    pthread_condattr_t attr;
    CHECK(pthread_condattr_init(&attr) == 0);
    CHECK(pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0);
    pthread_cond_t cv_mono;
    CHECK(pthread_cond_init(&cv_mono, &attr) == 0);
    CHECK(pthread_condattr_destroy(&attr) == 0);

    struct timespec m_now = {0, 0};
    CHECK(clock_gettime(CLOCK_MONOTONIC, &m_now) == 0);
    struct timespec m_abs = m_now;
    m_abs.tv_nsec += 60 * 1000000L;
    if (m_abs.tv_nsec >= 1000000000L) {
        m_abs.tv_sec += 1;
        m_abs.tv_nsec -= 1000000000L;
    }

    t0 = now_mono_ms();
    CHECK(pthread_mutex_lock(&mu) == 0);
    rc = pthread_cond_timedwait(&cv_mono, &mu, &m_abs);
    CHECK(pthread_mutex_unlock(&mu) == 0);
    t1 = now_mono_ms();
    CHECK(rc == ETIMEDOUT);
    CHECK(t1 - t0 >= 45 && t1 - t0 < 500);

    /* 3. CLOCK_MONOTONIC condvar woken early by signal. */
    bool ready = false;
    struct signalArgs sa = {.mu = &mu, .cv = &cv_mono, .ready = &ready, .delay_ms = 20};
    pthread_t th;
    CHECK(pthread_create(&th, NULL, signal_thread_fn, &sa) == 0);

    CHECK(clock_gettime(CLOCK_MONOTONIC, &m_now) == 0);
    m_abs = m_now;
    m_abs.tv_sec += 2;
    t0 = now_mono_ms();
    CHECK(pthread_mutex_lock(&mu) == 0);
    while (!ready) {
        rc = pthread_cond_timedwait(&cv_mono, &mu, &m_abs);
        CHECK(rc == 0);
    }
    CHECK(pthread_mutex_unlock(&mu) == 0);
    t1 = now_mono_ms();
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(t1 - t0 < 500);

    /* Destroy & reuse same condvar address with opposite clock (tests table delete). */
    CHECK(pthread_cond_destroy(&cv_mono) == 0);
    CHECK(pthread_cond_destroy(&cv_rt) == 0);
    CHECK(pthread_cond_init(&cv_mono, NULL) == 0); /* Now CLOCK_REALTIME! */
    CHECK(clock_gettime(CLOCK_REALTIME, &rt_now) == 0);
    rt_abs = rt_now;
    rt_abs.tv_nsec += 40 * 1000000L;
    if (rt_abs.tv_nsec >= 1000000000L) {
        rt_abs.tv_sec += 1;
        rt_abs.tv_nsec -= 1000000000L;
    }
    t0 = now_mono_ms();
    CHECK(pthread_mutex_lock(&mu) == 0);
    rc = pthread_cond_timedwait(&cv_mono, &mu, &rt_abs);
    CHECK(pthread_mutex_unlock(&mu) == 0);
    t1 = now_mono_ms();
    CHECK(rc == ETIMEDOUT);
    CHECK(t1 - t0 >= 30 && t1 - t0 < 500);
    CHECK(pthread_cond_destroy(&cv_mono) == 0);

    printf("PASS: test_simfaults (pthread_cond_timedwait REALTIME + MONOTONIC)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 4: Overlapping pause merge + freeze_monotonic=1 + epoll cap
 * -------------------------------------------------------------------------- */

static void child_overlapping_pause(void) {
    /* Config:
     *   PAUSE 50 150 1
     *   PAUSE 100 220 1
     * Merged pause is [50ms, 220ms] (170ms duration) with CLOCK_MONOTONIC & CLOCK_BOOTTIME frozen.
     */
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    CHECK(epfd >= 0);

    int64_t m0 = now_mono_ms();
    int64_t rt0 = now_rt_ms();
#ifdef CLOCK_BOOTTIME
    struct timespec bt0 = {0, 0};
    CHECK(clock_gettime(CLOCK_BOOTTIME, &bt0) == 0);
#endif

    /* epoll_wait(70ms) starts before 50ms, caps at 50ms, pauses through 220ms,
     * then finishes the remaining 20ms of virtual monotonic time (~240ms wall). */
    struct epoll_event ev;
    int n = epoll_wait(epfd, &ev, 1, 70);
    CHECK(n == 0);

    int64_t m1 = now_mono_ms();
    int64_t rt1 = now_rt_ms();
#ifdef CLOCK_BOOTTIME
    struct timespec bt1 = {0, 0};
    CHECK(clock_gettime(CLOCK_BOOTTIME, &bt1) == 0);
    int64_t boot_elapsed = ts_ms(&bt1) - ts_ms(&bt0);
    CHECK(boot_elapsed >= 55 && boot_elapsed <= 145);
#endif

    int64_t wall_elapsed = rt1 - rt0;
    int64_t mono_elapsed = m1 - m0;

    /* Wall clock must have passed 220ms + remaining ~20ms (>= 225ms, strictly > 180ms). */
    CHECK(wall_elapsed >= 220);
    /* Monotonic clock froze across the 170ms merged pause, so mono_elapsed ~= 70ms! */
    CHECK(mono_elapsed >= 55 && mono_elapsed <= 145);
    /* Wall minus monotonic should reflect the ~170ms freeze (not 0ms, not double-subtracted 220ms!). */
    int64_t frozen_ms = wall_elapsed - mono_elapsed;
    CHECK(frozen_ms >= 145 && frozen_ms <= 200);

    /* Sanity check poll, ppoll, select, pselect, usleep, clock_nanosleep. */
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    struct pollfd pf = {.fd = pfd[0], .events = POLLIN, .revents = 0};
    CHECK(poll(&pf, 1, 5) == 0);
    struct timespec t5 = {0, 5 * 1000000L};
    CHECK(ppoll(&pf, 1, &t5, NULL) == 0);
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(pfd[0], &rfds);
    struct timeval tv5 = {0, 5000};
    CHECK(select(pfd[0] + 1, &rfds, NULL, NULL, &tv5) == 0);
    FD_ZERO(&rfds);
    FD_SET(pfd[0], &rfds);
    CHECK(pselect(pfd[0] + 1, &rfds, NULL, NULL, &t5, NULL) == 0);
    CHECK(usleep(5000) == 0);
    CHECK(clock_nanosleep(CLOCK_MONOTONIC, 0, &t5, NULL) == 0);
    CHECK(close(pfd[0]) == 0);
    CHECK(close(pfd[1]) == 0);
    CHECK(close(epfd) == 0);

    printf("PASS: test_simfaults (overlapping pause merge [50,150]+[100,220] & freeze_monotonic=1)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 5: SIMFAULTS_LIVE dynamic append reload
 * -------------------------------------------------------------------------- */

static void child_live_reload(void) {
    const char *ready_fd_env = getenv("TEST_LIVE_READY_FD");
    CHECK(ready_fd_env != NULL);
    int ready_fd = atoi(ready_fd_env);

    int64_t rt0 = now_rt_ms();
    int64_t m0 = now_mono_ms();

    /* Signal parent that we are running. */
    char ok = 'R';
    CHECK(write(ready_fd, &ok, 1) == 1);
    CHECK(close(ready_fd) == 0);

    /* Poll until parent's live CLOCK_STEP (+10s realtime) is observed. */
    bool saw_step = false;
    for (int i = 0; i < 200; i++) {
        int64_t rt = now_rt_ms();
        if (rt - rt0 >= 9500) {
            saw_step = true;
            break;
        }
        struct timespec sl = {0, 5 * 1000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(saw_step);

    /* Wait until parent's live PAUSE (0..220ms, freeze_monotonic=1) finishes. */
    int64_t rt_after_step = now_rt_ms();
    for (int i = 0; i < 100; i++) {
        struct timespec sl = {0, 5 * 1000000L};
        (void)nanosleep(&sl, NULL);
        if (now_rt_ms() - rt_after_step >= 180) break;
    }
    int64_t m_end = now_mono_ms();
    /* Monotonic advanced much less than real 220ms due to live freeze_monotonic pause. */
    CHECK(m_end - m0 < 180);

    printf("PASS: test_simfaults (SIMFAULTS_LIVE dynamic append reload)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 6: fork() safety under concurrent thread activity
 * -------------------------------------------------------------------------- */

struct forkSpinArgs {
    atomic_bool stop;
};

static void *fork_spinner_fn(void *arg) {
    struct forkSpinArgs *a = (struct forkSpinArgs *)arg;
    while (!atomic_load(&a->stop)) {
        struct timespec ts = {0, 0};
        (void)clock_gettime(CLOCK_REALTIME, &ts);
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return NULL;
}

static void child_fork_safety(void) {
    struct forkSpinArgs sa;
    atomic_init(&sa.stop, false);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, fork_spinner_fn, &sa) == 0);

    struct timespec brief = {0, 10 * 1000000L};
    (void)nanosleep(&brief, NULL);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        struct timespec ts = {0, 0};
        struct timespec sl = {0, 25 * 1000000L};
        CHECK(nanosleep(&sl, NULL) == 0);
        CHECK(clock_gettime(CLOCK_REALTIME, &ts) == 0);
        CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
        pthread_cond_t cv;
        CHECK(pthread_cond_init(&cv, NULL) == 0);
        CHECK(pthread_cond_destroy(&cv) == 0);
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    atomic_store(&sa.stop, true);
    CHECK(pthread_join(th, NULL) == 0);
    struct timespec after = {0, 0};
    CHECK(clock_gettime(CLOCK_REALTIME, &after) == 0);
    printf("PASS: test_simfaults (fork() lock safety & child trace suppression)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 7: Multi-threaded clock fast-path & zero-starvation stress
 * -------------------------------------------------------------------------- */

struct mtClockWorker {
    atomic_bool *stop;
    atomic_uint_fast64_t iters;
    atomic_int_fast64_t max_rt_ms;
    atomic_bool mono_regressed;
};

static void *mt_clock_spinner_fn(void *arg) {
    struct mtClockWorker *w = (struct mtClockWorker *)arg;
    struct timespec prev_m = {0, 0};
    CHECK(clock_gettime(CLOCK_MONOTONIC, &prev_m) == 0);
    int64_t prev_m_ns = (int64_t)prev_m.tv_sec * 1000000000LL + (int64_t)prev_m.tv_nsec;
    uint64_t count = 0;
    int64_t max_rt = INT64_MIN;

    while (!atomic_load_explicit(w->stop, memory_order_acquire)) {
        struct timespec m = {0, 0};
        struct timespec r = {0, 0};
        CHECK(clock_gettime(CLOCK_MONOTONIC, &m) == 0);
        CHECK(clock_gettime(CLOCK_REALTIME, &r) == 0);
        int64_t m_ns = (int64_t)m.tv_sec * 1000000000LL + (int64_t)m.tv_nsec;
        if (m_ns < prev_m_ns) {
            atomic_store_explicit(&w->mono_regressed, true, memory_order_release);
            break;
        }
        prev_m_ns = m_ns;
        int64_t r_ms = ts_ms(&r);
        if (r_ms > max_rt) max_rt = r_ms;

        if ((count & 63u) == 0u) {
            struct timeval tv = {0, 0};
            struct timespec ut = {0, 0};
            CHECK(gettimeofday(&tv, NULL) == 0);
            CHECK(time(NULL) > 0);
            CHECK(timespec_get(&ut, TIME_UTC) == TIME_UTC);
        }
        count++;
        if ((count & 255u) == 0u) {
            atomic_store_explicit(&w->iters, count, memory_order_relaxed);
        }
    }
    atomic_store_explicit(&w->iters, count, memory_order_release);
    atomic_store_explicit(&w->max_rt_ms, max_rt, memory_order_release);
    return NULL;
}

static void child_mt_clock_stress(void) {
    const char *ready_fd_env = getenv("TEST_LIVE_READY_FD");
    CHECK(ready_fd_env != NULL);
    int ready_fd = atoi(ready_fd_env);

    int64_t rt0 = now_rt_ms();
    struct timespec m0_ts = {0, 0};
    CHECK(clock_gettime(CLOCK_MONOTONIC, &m0_ts) == 0);
    int64_t prev_m_ns = (int64_t)m0_ts.tv_sec * 1000000000LL + (int64_t)m0_ts.tv_nsec;

    atomic_bool stop;
    atomic_init(&stop, false);

    enum {
        N_SPINNERS = 3
    };
    struct mtClockWorker workers[N_SPINNERS];
    pthread_t threads[N_SPINNERS];
    for (int i = 0; i < N_SPINNERS; i++) {
        workers[i].stop = &stop;
        atomic_init(&workers[i].iters, 0);
        atomic_init(&workers[i].max_rt_ms, INT64_MIN);
        atomic_init(&workers[i].mono_regressed, false);
        CHECK(pthread_create(&threads[i], NULL, mt_clock_spinner_fn, &workers[i]) == 0);
    }

    /* Signal parent that all 3 IO-thread-style clock spinners are hammering. */
    char ok = 'R';
    CHECK(write(ready_fd, &ok, 1) == 1);
    CHECK(close(ready_fd) == 0);

    /* Phase 1: Main thread queries clocks while spinners hammer across static CLOCK_SKEW
     * (20..120ms, +200000ppm), static CLOCK_STEP (60ms, +500ms both), live CLOCK_STEP
     * (+5s realtime), and live PAUSE (150..230ms, freeze_monotonic=1). */
    uint64_t main_iters = 0;
    bool reached_post_pause = false;
    for (int poll_i = 0; poll_i < 2000; poll_i++) {
        struct timespec m = {0, 0};
        struct timespec r = {0, 0};
        CHECK(clock_gettime(CLOCK_MONOTONIC, &m) == 0);
        CHECK(clock_gettime(CLOCK_REALTIME, &r) == 0);
        int64_t m_ns = (int64_t)m.tv_sec * 1000000000LL + (int64_t)m.tv_nsec;
        CHECK(m_ns >= prev_m_ns);
        prev_m_ns = m_ns;
        main_iters++;

        if (ts_ms(&r) - rt0 >= 5780) {
            reached_post_pause = true;
            break;
        }
        struct timespec brief = {0, 1000000L};
        (void)nanosleep(&brief, NULL);
    }
    CHECK(reached_post_pause);

    /* Phase 2: Post-pause zero-starvation burst — main thread completes 20,000
     * clock_gettime() calls under full 3-spinner contention without being starved. */
    int64_t burst_start_ms = now_mono_ms();
    for (int i = 0; i < 20000; i++) {
        struct timespec m = {0, 0};
        CHECK(clock_gettime(CLOCK_MONOTONIC, &m) == 0);
        int64_t m_ns = (int64_t)m.tv_sec * 1000000000LL + (int64_t)m.tv_nsec;
        CHECK(m_ns >= prev_m_ns);
        prev_m_ns = m_ns;
        main_iters++;
    }
    int64_t burst_elapsed_ms = now_mono_ms() - burst_start_ms;
    CHECK(burst_elapsed_ms < 2000);

    atomic_store_explicit(&stop, true, memory_order_release);
    for (int i = 0; i < N_SPINNERS; i++) {
        CHECK(pthread_join(threads[i], NULL) == 0);
        CHECK(!atomic_load_explicit(&workers[i].mono_regressed, memory_order_acquire));
        uint64_t w_iters = atomic_load_explicit(&workers[i].iters, memory_order_acquire);
        int64_t w_max_rt = atomic_load_explicit(&workers[i].max_rt_ms, memory_order_acquire);
        CHECK(w_iters >= 10000);
        CHECK(w_max_rt - rt0 >= 5500);
    }
    CHECK(main_iters >= 20000);

    printf("PASS: test_simfaults (multi-threaded clock fast-path & zero-starvation stress, burst=%" PRId64 "ms)\n",
           burst_elapsed_ms);
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 8: FD & epoll leak accounting + fork child exemption
 * -------------------------------------------------------------------------- */

static int make_loopback_listener(uint16_t *port_out) {
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);
    int one = 1;
    CHECK(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(lfd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
    CHECK(listen(lfd, 8) == 0);

    socklen_t slen = sizeof(sin);
    CHECK(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    *port_out = ntohs(sin.sin_port);
    return lfd;
}

static int connect_loopback_tcp(uint16_t port) {
    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    CHECK(connect(cfd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
    return cfd;
}

static void child_fd_epoll_accounting(void) {
    uint16_t port = 0;
    int lfd = make_loopback_listener(&port);

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    CHECK(epfd >= 0);

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = lfd;
    CHECK(epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev) == 0);

    /* Connection 1: clean ADD -> duplicate ADD (EEXIST) -> MOD -> DEL -> close(). */
    int cfd1 = connect_loopback_tcp(port);
    struct sockaddr_in peer1;
    socklen_t peer1_len = sizeof(peer1);
    int afd1 = accept(lfd, (struct sockaddr *)&peer1, &peer1_len);
    CHECK(afd1 >= 0);

    ev.events = EPOLLIN;
    ev.data.fd = afd1;
    CHECK(epoll_ctl(epfd, EPOLL_CTL_ADD, afd1, &ev) == 0);
    errno = 0;
    CHECK(epoll_ctl(epfd, EPOLL_CTL_ADD, afd1, &ev) == -1 && errno == EEXIST);
    ev.events = EPOLLIN | EPOLLOUT;
    CHECK(epoll_ctl(epfd, EPOLL_CTL_MOD, afd1, &ev) == 0);
    CHECK(epoll_ctl(epfd, EPOLL_CTL_DEL, afd1, NULL) == 0);
    CHECK(close(afd1) == 0);
    CHECK(close(cfd1) == 0);

    /* Connection 2: register in epfd via accept4, then fork() and close inherited FDs in child. */
    int cfd2 = connect_loopback_tcp(port);
    int afd2 = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(afd2 >= 0);

    ev.events = EPOLLIN;
    ev.data.fd = afd2;
    CHECK(epoll_ctl(epfd, EPOLL_CTL_ADD, afd2, &ev) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        /* Closing inherited epoll-registered FDs in fork child MUST NOT false-positive. */
        (void)close(afd2);
        (void)close(lfd);
        (void)close(cfd2);
        (void)close(epfd);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Closing an epfd clears epoll_refcount of all watched FDs so later close() is clean. */
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    int epfd2 = epoll_create1(EPOLL_CLOEXEC);
    CHECK(epfd2 >= 0);
    ev.events = EPOLLIN;
    ev.data.fd = pfd[0];
    CHECK(epoll_ctl(epfd2, EPOLL_CTL_ADD, pfd[0], &ev) == 0);
    CHECK(close(epfd2) == 0);
    CHECK(close(pfd[0]) == 0);
    CHECK(close(pfd[1]) == 0);

    /* Deliberate leak bug: close(afd2) WITHOUT EPOLL_CTL_DEL -> must emit fd_close_while_in_epoll! */
    const char *bug_fd_path = getenv("TEST_BUG_FD_FILE");
    CHECK(bug_fd_path != NULL);
    char fd_num_buf[32];
    snprintf(fd_num_buf, sizeof(fd_num_buf), "%d", afd2);
    write_file_str(bug_fd_path, fd_num_buf);

    CHECK(close(afd2) == 0);
    CHECK(close(cfd2) == 0);

    /* Listener closed while still in epfd (mirrors Valkey finishShutdown -> closeListeningSockets)
     * must NOT emit fd_close_while_in_epoll. */
    CHECK(close(lfd) == 0);
    CHECK(close(epfd) == 0);

    /* Wait past 250ms and query clock so periodic fd_epoll_summary fires before clean exit. */
    struct timespec sl = {0, 270 * 1000000L};
    CHECK(nanosleep(&sl, NULL) == 0);
    (void)now_mono_ms();

    printf("PASS: test_simfaults (FD & epoll leak accounting + fork child silence)\n");
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 9: Deterministic SOCK_IO_FAULT injection & SOCK_IO_CLEAR
 * -------------------------------------------------------------------------- */

static void drain_exact(int fd, size_t expected) {
    char buf[256];
    size_t got = 0;
    while (got < expected) {
        size_t chunk = (expected - got < sizeof(buf)) ? (expected - got) : sizeof(buf);
        ssize_t n = read(fd, buf, chunk);
        CHECK(n > 0);
        got += (size_t)n;
    }
}

static void child_sock_io_short_write(void) {
    /* Config: SOCK_IO_FAULT 0 5000 short_write 2 7
     * Also verifies non-TCP pipe and internal SIMDISK_ADDR socket are exempt. */
    uint16_t port = 0;
    int lfd = make_loopback_listener(&port);
    int cfd = connect_loopback_tcp(port);
    int afd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    CHECK(afd >= 0);

    /* Internal simdisk peer socket (if SIMDISK_ADDR matches a separate loopback listener)
     * must NOT be faulted and NOT counted in open_connect_tcp_fds. */
    const char *sd_port_env = getenv("TEST_SIMDISK_PORT");
    int sd_lfd = -1;
    int sd_cfd = -1;
    int sd_afd = -1;
    if (sd_port_env != NULL) {
        uint16_t sd_port = (uint16_t)atoi(sd_port_env);
        sd_lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(sd_lfd >= 0);
        int one = 1;
        CHECK(setsockopt(sd_lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(sd_port);
        CHECK(bind(sd_lfd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
        CHECK(listen(sd_lfd, 4) == 0);
        sd_cfd = connect_loopback_tcp(sd_port);
        sd_afd = accept(sd_lfd, NULL, NULL);
        CHECK(sd_afd >= 0);
    }

    char payload[32];
    memset(payload, 'A', sizeof(payload));

    /* Call 1 (write): full 32 bytes. */
    CHECK(write(afd, payload, sizeof(payload)) == 32);
    drain_exact(cfd, 32);

    /* Call 2 (write): capped to short_bytes=7! */
    CHECK(write(afd, payload, sizeof(payload)) == 7);
    drain_exact(cfd, 7);

    /* Call 3 (send): full 32 bytes. */
    CHECK(send(afd, payload, sizeof(payload), 0) == 32);
    drain_exact(cfd, 32);

    /* Call 4 (send): capped to short_bytes=7! */
    CHECK(send(afd, payload, sizeof(payload), 0) == 7);
    drain_exact(cfd, 7);

    /* Call 5 (writev): full 32 bytes. */
    struct iovec iov[2] = {{payload, 16}, {payload + 16, 16}};
    CHECK(writev(afd, iov, 2) == 32);
    drain_exact(cfd, 32);

    /* Call 6 (writev): capped to short_bytes=7! */
    CHECK(writev(afd, iov, 2) == 7);
    drain_exact(cfd, 7);

    /* Non-TCP pipe is NEVER affected by SOCK_IO_FAULT. */
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    for (int i = 0; i < 4; i++) {
        CHECK(write(pfd[1], payload, sizeof(payload)) == 32);
        drain_exact(pfd[0], 32);
    }
    CHECK(close(pfd[0]) == 0);
    CHECK(close(pfd[1]) == 0);

    /* Internal SIMDISK_ADDR socket is NEVER affected by SOCK_IO_FAULT. */
    if (sd_cfd >= 0) {
        for (int i = 0; i < 4; i++) {
            CHECK(write(sd_cfd, payload, sizeof(payload)) == 32);
            drain_exact(sd_afd, 32);
        }
        CHECK(close(sd_afd) == 0);
        CHECK(close(sd_cfd) == 0);
        CHECK(close(sd_lfd) == 0);
    }

    /* Appending SOCK_IO_CLEAR via SIMFAULTS_LIVE immediately disables short_write. */
    const char *live_path = getenv("SIMFAULTS_LIVE");
    if (live_path != NULL) {
        append_file_str(live_path, "SOCK_IO_CLEAR 0\n");
        struct timespec sl = {0, 5 * 1000000L};
        CHECK(nanosleep(&sl, NULL) == 0);
        for (int i = 0; i < 4; i++) {
            CHECK(write(afd, payload, sizeof(payload)) == 32);
            drain_exact(cfd, 32);
        }
    }

    CHECK(close(afd) == 0);
    CHECK(close(cfd) == 0);
    CHECK(close(lfd) == 0);
    printf("PASS: test_simfaults (SOCK_IO_FAULT short_write + pipe/simdisk exemption + SOCK_IO_CLEAR)\n");
}

static void child_sock_io_errnos(void) {
    /* Runs under 3 separate modes selected by TEST_SOCK_ERR_EXPECT: eagain | econnreset | epipe. */
    const char *expect = getenv("TEST_SOCK_ERR_EXPECT");
    CHECK(expect != NULL);
    int want_errno = 0;
    bool faults_read = false;
    if (strcmp(expect, "eagain") == 0) {
        want_errno = EAGAIN;
        faults_read = true;
    } else if (strcmp(expect, "econnreset") == 0) {
        want_errno = ECONNRESET;
        faults_read = true;
    } else if (strcmp(expect, "epipe") == 0) {
        want_errno = EPIPE;
        faults_read = false;
    } else {
        CHECK(0);
    }

    uint16_t port = 0;
    int lfd = make_loopback_listener(&port);
    int cfd = connect_loopback_tcp(port);
    int afd = accept(lfd, NULL, NULL);
    CHECK(afd >= 0);

    char msg[8] = "1234567";
    char rbuf[8];

    /* Rule has every_n=2 with independent per-direction counters:
     * - For epipe (write-only): write hit 1 = OK, read NOT counted & OK, write hit 2 = EPIPE.
     * - For eagain/econnreset (read+write): read and write counters advance independently so
     *   interleaving read() and write() cannot phase-lock write() onto 100% faults. */
    if (!faults_read) {
        CHECK(write(afd, msg, 7) == 7);
        CHECK(read(cfd, rbuf, 7) == 7);
        errno = 0;
        CHECK(write(afd, msg, 7) == -1 && errno == want_errno);
        /* Subsequent read is still unaffected by write-only EPIPE rule. */
        CHECK(write(afd, msg, 7) == 7);
        CHECK(recv(cfd, rbuf, 7, 0) == 7);
    } else {
        /* Interleave writes and reads: every 2nd write faults and every 2nd read faults,
         * never phase-locking one direction into consecutive faults. */
        CHECK(write(afd, msg, 7) == 7); /* write hit 1 -> OK */
        CHECK(read(cfd, rbuf, 7) == 7); /* read  hit 1 -> OK */
        errno = 0;
        CHECK(send(afd, msg, 7, 0) == -1 && errno == want_errno); /* write hit 2 -> fault */
        errno = 0;
        CHECK(read(cfd, rbuf, 7) == -1 && errno == want_errno); /* read  hit 2 -> fault */
        CHECK(write(afd, msg, 7) == 7);                         /* write hit 3 -> OK */
        CHECK(read(cfd, rbuf, 7) == 7);                         /* read  hit 3 -> OK */
        errno = 0;
        CHECK(write(afd, msg, 7) == -1 && errno == want_errno); /* write hit 4 -> fault */
        errno = 0;
        CHECK(recv(cfd, rbuf, 7, 0) == -1 && errno == want_errno); /* read  hit 4 -> fault */
        /* Drain nothing extra; verify next write still recovers immediately. */
        CHECK(write(afd, msg, 7) == 7); /* write hit 5 -> OK */
        CHECK(read(cfd, rbuf, 7) == 7); /* read  hit 5 -> OK */
    }

    CHECK(close(afd) == 0);
    CHECK(close(cfd) == 0);
    CHECK(close(lfd) == 0);
    printf("PASS: test_simfaults (SOCK_IO_FAULT %s deterministic every_n=2)\n", expect);
}

/* --------------------------------------------------------------------------
 * Preloaded sub-case 10: pthread_cancel() safety under SIMFAULTS_LIVE + PAUSE
 * -------------------------------------------------------------------------- */

struct cancelClockWorker {
    atomic_bool started;
    atomic_bool in_clock_query;
    atomic_uint_fast64_t *spurious_cancels;
};

static void cancel_clock_cleanup(void *arg) {
    struct cancelClockWorker *w = (struct cancelClockWorker *)arg;
    if (atomic_load_explicit(&w->in_clock_query, memory_order_acquire)) {
        atomic_fetch_add_explicit(w->spurious_cancels, 1, memory_order_acq_rel);
    }
}

static void *cancel_clock_worker_fn(void *arg) {
    struct cancelClockWorker *w = (struct cancelClockWorker *)arg;
    pthread_cleanup_push(cancel_clock_cleanup, w);
    atomic_store_explicit(&w->started, true, memory_order_release);

    for (uint64_t iter = 0;; iter++) {
        pthread_testcancel();

        atomic_store_explicit(&w->in_clock_query, true, memory_order_release);
        struct timespec ts_m = {0, 0};
        struct timespec ts_r = {0, 0};
        CHECK(clock_gettime(CLOCK_MONOTONIC, &ts_m) == 0);
        CHECK(clock_gettime(CLOCK_REALTIME, &ts_r) == 0);
        if ((iter & 31u) == 0u) {
            struct timeval tv = {0, 0};
            struct timespec ut = {0, 0};
            CHECK(gettimeofday(&tv, NULL) == 0);
            CHECK(time(NULL) > 0);
            CHECK(timespec_get(&ut, TIME_UTC) == TIME_UTC);
        }
        atomic_store_explicit(&w->in_clock_query, false, memory_order_release);
    }

    pthread_cleanup_pop(0);
    return NULL;
}

static void *cancel_nanosleep_worker_fn(void *arg) {
    atomic_bool *started = (atomic_bool *)arg;
    atomic_store_explicit(started, true, memory_order_release);
    struct timespec long_sleep = {10, 0};
    (void)nanosleep(&long_sleep, NULL);
    return NULL;
}

static void child_cancel_safety(void) {
    const char *live_path = getenv("SIMFAULTS_LIVE");
    CHECK(live_path != NULL && live_path[0] != '\0');

    /* Negative check 1: caller's PTHREAD_CANCEL_DISABLE state is preserved across
     * clock_gettime() and live-file reload (not blindly reset to ENABLE). */
    {
        int prev = PTHREAD_CANCEL_ENABLE;
        CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &prev) == 0);
        struct timespec brief = {0, 2 * 1000000L};
        (void)nanosleep(&brief, NULL);
        struct timespec ts = {0, 0};
        CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
        int after = -1;
        CHECK(pthread_setcancelstate(prev, &after) == 0);
        CHECK(after == PTHREAD_CANCEL_DISABLE);
    }

    /* Negative check 2: repeatedly canceling workers hammering non-cancellation-point
     * clock calls across 1ms SIMFAULTS_LIVE reloads and an active PAUSE must neither
     * cancel inside the clock call nor orphan simfaults.lock / g_live_poll_busy /
     * pause_active_threads. */
    atomic_uint_fast64_t spurious_cancels;
    atomic_init(&spurious_cancels, 0);

    int64_t rt_base = now_rt_ms();
    int64_t mono_base = now_mono_ms();
    int64_t expected_step_ms = 0;

    for (int wave = 0; wave < 16; wave++) {
        if (wave == 8) {
            /* Inject a brief live PAUSE (~40ms) right as the wave starts so workers
             * enter simfaults_pause_and_read_clock()'s clock_nanosleep loop when canceled. */
            int64_t cur_sim_ms = now_mono_ms() - mono_base;
            if (cur_sim_ms < 0) cur_sim_ms = 0;
            char rule[128];
            snprintf(rule, sizeof(rule), "PAUSE %" PRId64 " %" PRId64 " 1\n", cur_sim_ms + 2, cur_sim_ms + 42);
            append_file_str(live_path, rule);
        }

        struct cancelClockWorker workers[2];
        pthread_t ths[2];
        for (int i = 0; i < 2; i++) {
            atomic_init(&workers[i].started, false);
            atomic_init(&workers[i].in_clock_query, false);
            workers[i].spurious_cancels = &spurious_cancels;
            CHECK(pthread_create(&ths[i], NULL, cancel_clock_worker_fn, &workers[i]) == 0);
        }
        for (int i = 0; i < 2; i++) {
            while (!atomic_load_explicit(&workers[i].started, memory_order_acquire)) {
                struct timespec tiny = {0, 200000L};
                (void)nanosleep(&tiny, NULL);
            }
        }

        /* Let workers cross multiple 1ms SIMFAULTS_LIVE poll windows before canceling. */
        struct timespec gap = {0, 3 * 1000000L};
        (void)nanosleep(&gap, NULL);

        for (int i = 0; i < 2; i++) {
            CHECK(pthread_cancel(ths[i]) == 0);
        }
        for (int i = 0; i < 2; i++) {
            void *ret = NULL;
            CHECK(pthread_join(ths[i], &ret) == 0);
            CHECK(ret == PTHREAD_CANCELED);
        }

        /* Append a live CLOCK_STEP and verify the main thread still acquires
         * simfaults.lock and polls SIMFAULTS_LIVE cleanly (neither lock nor
         * g_live_poll_busy is wedged). */
        append_file_str(live_path, "CLOCK_STEP 0 100000 realtime\n");
        expected_step_ms += 100;
        bool observed = false;
        for (int tries = 0; tries < 200; tries++) {
            if (now_rt_ms() - rt_base >= expected_step_ms - 10) {
                observed = true;
                break;
            }
            struct timespec wait_poll = {0, 1000000L};
            (void)nanosleep(&wait_poll, NULL);
        }
        CHECK(observed);
    }
    CHECK(atomic_load_explicit(&spurious_cancels, memory_order_acquire) == 0);

    /* Positive check: genuine POSIX cancellation points (nanosleep) remain cancelable
     * promptly under libsimfaults_preload without wedging shim state. */
    {
        atomic_bool sleeper_started;
        atomic_init(&sleeper_started, false);
        pthread_t th;
        CHECK(pthread_create(&th, NULL, cancel_nanosleep_worker_fn, &sleeper_started) == 0);
        while (!atomic_load_explicit(&sleeper_started, memory_order_acquire)) {
            struct timespec tiny = {0, 200000L};
            (void)nanosleep(&tiny, NULL);
        }
        struct timespec settle = {0, 10 * 1000000L};
        (void)nanosleep(&settle, NULL);

        int64_t cancel_t0 = now_mono_ms();
        CHECK(pthread_cancel(th) == 0);
        void *ret = NULL;
        CHECK(pthread_join(th, &ret) == 0);
        CHECK(ret == PTHREAD_CANCELED);
        CHECK(now_mono_ms() - cancel_t0 < 1500);

        append_file_str(live_path, "CLOCK_STEP 0 500000 realtime\n");
        expected_step_ms += 500;
        bool observed = false;
        for (int tries = 0; tries < 200; tries++) {
            if (now_rt_ms() - rt_base >= expected_step_ms - 10) {
                observed = true;
                break;
            }
            struct timespec wait_poll = {0, 1000000L};
            (void)nanosleep(&wait_poll, NULL);
        }
        CHECK(observed);
    }

    printf("PASS: test_simfaults (pthread_cancel safety across SIMFAULTS_LIVE, PAUSE, and nanosleep)\n");
}

/* --------------------------------------------------------------------------
 * Parent test orchestrator
 * -------------------------------------------------------------------------- */

static bool resolve_so_path(const char *argv0, char *out, size_t cap) {
    const char *env_so = getenv("SIMFAULTS_SO");
    if (env_so && env_so[0] != '\0') {
        snprintf(out, cap, "%s", env_so);
        return access(out, R_OK) == 0;
    }

    char copy[PATH_MAX];
    snprintf(copy, sizeof(copy), "%s", argv0);
    char *dir = dirname(copy);
    int n = snprintf(out, cap, "%s/libsimfaults_preload.so", dir);
    if (n > 0 && (size_t)n < cap && access(out, R_OK) == 0) return true;
    return false;
}

struct childEnvSpec {
    const char *mode;
    const char *node_id;
    const char *node_map;
    const char *check_endpoints;
    const char *origin_ns;
    const char *fixed_rt_ms;
    const char *cfg_path;
    const char *live_path;
    const char *trace_path;
    const char *boot_id;
};

static int spawn_preloaded(const char *self_exe,
                           const char *so_path,
                           const struct childEnvSpec *spec,
                           char *stderr_buf,
                           size_t stderr_cap) {
    int errpipe[2] = {-1, -1};
    if (stderr_buf && stderr_cap > 0) {
        CHECK(pipe(errpipe) == 0);
    }

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (errpipe[1] >= 0) {
            CHECK(dup2(errpipe[1], STDERR_FILENO) == STDERR_FILENO);
            close(errpipe[0]);
            close(errpipe[1]);
        }
        CHECK(setenv("LD_PRELOAD", so_path, 1) == 0);
        CHECK(setenv("LD_BIND_NOW", "1", 1) == 0);
        CHECK(setenv("TEST_SIMFAULTS_MODE", spec->mode, 1) == 0);

        const char *unset_list[] = {
            "SIMFAULTS_NODE_ID",
            "SIMFAULTS_NODE_MAP",
            "SIMFAULTS_CHECK_ENDPOINTS",
            "SIMFAULTS_ORIGIN_NS",
            "SIMFAULTS_FIXED_REALTIME_MS",
            "SIMFAULTS_CFG",
            "SIMFAULTS_LIVE",
            "SIMFAULTS_TRACE_FILE",
            "VALKEY_DST_BOOT_ID",
        };
        for (size_t i = 0; i < sizeof(unset_list) / sizeof(unset_list[0]); i++) {
            (void)unsetenv(unset_list[i]);
        }

        if (spec->node_id) CHECK(setenv("SIMFAULTS_NODE_ID", spec->node_id, 1) == 0);
        if (spec->node_map) CHECK(setenv("SIMFAULTS_NODE_MAP", spec->node_map, 1) == 0);
        if (spec->check_endpoints) CHECK(setenv("SIMFAULTS_CHECK_ENDPOINTS", spec->check_endpoints, 1) == 0);
        if (spec->origin_ns) CHECK(setenv("SIMFAULTS_ORIGIN_NS", spec->origin_ns, 1) == 0);
        if (spec->fixed_rt_ms) CHECK(setenv("SIMFAULTS_FIXED_REALTIME_MS", spec->fixed_rt_ms, 1) == 0);
        if (spec->cfg_path) CHECK(setenv("SIMFAULTS_CFG", spec->cfg_path, 1) == 0);
        if (spec->live_path) CHECK(setenv("SIMFAULTS_LIVE", spec->live_path, 1) == 0);
        if (spec->trace_path) CHECK(setenv("SIMFAULTS_TRACE_FILE", spec->trace_path, 1) == 0);
        if (spec->boot_id) CHECK(setenv("VALKEY_DST_BOOT_ID", spec->boot_id, 1) == 0);

        execl(self_exe, self_exe, (char *)NULL);
        perror("execl");
        _exit(127);
    }

    if (errpipe[1] >= 0) {
        close(errpipe[1]);
        size_t pos = 0;
        while (pos + 1 < stderr_cap) {
            ssize_t n = read(errpipe[0], stderr_buf + pos, stderr_cap - 1 - pos);
            if (n <= 0) break;
            pos += (size_t)n;
        }
        stderr_buf[pos] = '\0';
        close(errpipe[0]);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void run_live_reload_test(const char *self_exe, const char *so_path, const char *tmpdir) {
    char live_path[PATH_MAX];
    char trace_path[PATH_MAX];
    snprintf(live_path, sizeof(live_path), "%s/live.ctl", tmpdir);
    snprintf(trace_path, sizeof(trace_path), "%s/live_trace.jsonl", tmpdir);
    (void)unlink(live_path);
    (void)unlink(trace_path);

    int ready_pipe[2];
    CHECK(pipe(ready_pipe) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(ready_pipe[0]);
        char fd_str[32];
        snprintf(fd_str, sizeof(fd_str), "%d", ready_pipe[1]);
        CHECK(setenv("LD_PRELOAD", so_path, 1) == 0);
        CHECK(setenv("LD_BIND_NOW", "1", 1) == 0);
        CHECK(setenv("TEST_SIMFAULTS_MODE", "live_reload", 1) == 0);
        CHECK(setenv("TEST_LIVE_READY_FD", fd_str, 1) == 0);
        CHECK(setenv("SIMFAULTS_NODE_ID", "n_live", 1) == 0);
        CHECK(setenv("SIMFAULTS_ORIGIN_NS", "now", 1) == 0);
        CHECK(setenv("SIMFAULTS_LIVE", live_path, 1) == 0);
        CHECK(setenv("SIMFAULTS_TRACE_FILE", trace_path, 1) == 0);
        (void)unsetenv("SIMFAULTS_CFG");
        (void)unsetenv("SIMFAULTS_FIXED_REALTIME_MS");
        (void)unsetenv("SIMFAULTS_NODE_MAP");
        execl(self_exe, self_exe, (char *)NULL);
        _exit(127);
    }
    close(ready_pipe[1]);

    char ready_byte = 0;
    CHECK(read(ready_pipe[0], &ready_byte, 1) == 1 && ready_byte == 'R');
    close(ready_pipe[0]);

    /* Append live clock step across a split partial write, then live pause. */
    append_file_str(live_path, "CLOCK_STEP 0 ");
    struct timespec split_gap = {0, 10 * 1000000L};
    (void)nanosleep(&split_gap, NULL);
    append_file_str(live_path, "10000000 realtime\n");
    struct timespec brief = {0, 20 * 1000000L};
    (void)nanosleep(&brief, NULL);
    append_file_str(live_path, "PAUSE 0 220 1\n");

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    char trace[4096];
    CHECK(read_file_str(trace_path, trace, sizeof(trace)) > 0);
    CHECK(strstr(trace, "\"node_id\":\"n_live\"") != NULL);
    CHECK(strstr(trace, "\"event\":\"clock_step\",\"clock\":\"realtime\",\"delta_us\":10000000") != NULL);
    CHECK(strstr(trace, "\"event\":\"pause_enter\"") != NULL);
    CHECK(strstr(trace, "\"event\":\"pause_exit\"") != NULL);
}

static void run_mt_clock_stress_test(const char *self_exe, const char *so_path, const char *tmpdir) {
    char cfg_path[PATH_MAX];
    char live_path[PATH_MAX];
    char trace_path[PATH_MAX];
    snprintf(cfg_path, sizeof(cfg_path), "%s/mt_stress.cfg", tmpdir);
    snprintf(live_path, sizeof(live_path), "%s/mt_stress.live", tmpdir);
    snprintf(trace_path, sizeof(trace_path), "%s/mt_stress_trace.jsonl", tmpdir);
    (void)unlink(live_path);
    (void)unlink(trace_path);

    write_file_str(cfg_path,
                   "CLOCK_SKEW 20 120 200000 both\n"
                   "CLOCK_STEP 60 500000 both\n");

    int ready_pipe[2];
    CHECK(pipe(ready_pipe) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(ready_pipe[0]);
        char fd_str[32];
        snprintf(fd_str, sizeof(fd_str), "%d", ready_pipe[1]);
        CHECK(setenv("LD_PRELOAD", so_path, 1) == 0);
        CHECK(setenv("LD_BIND_NOW", "1", 1) == 0);
        CHECK(setenv("TEST_SIMFAULTS_MODE", "mt_clock_stress", 1) == 0);
        CHECK(setenv("TEST_LIVE_READY_FD", fd_str, 1) == 0);
        CHECK(setenv("SIMFAULTS_NODE_ID", "n_mt", 1) == 0);
        CHECK(setenv("SIMFAULTS_ORIGIN_NS", "now", 1) == 0);
        CHECK(setenv("SIMFAULTS_CFG", cfg_path, 1) == 0);
        CHECK(setenv("SIMFAULTS_LIVE", live_path, 1) == 0);
        CHECK(setenv("SIMFAULTS_TRACE_FILE", trace_path, 1) == 0);
        (void)unsetenv("SIMFAULTS_FIXED_REALTIME_MS");
        (void)unsetenv("SIMFAULTS_NODE_MAP");
        (void)unsetenv("VALKEY_DST_BOOT_ID");
        execl(self_exe, self_exe, (char *)NULL);
        _exit(127);
    }
    close(ready_pipe[1]);

    char ready_byte = 0;
    CHECK(read(ready_pipe[0], &ready_byte, 1) == 1 && ready_byte == 'R');
    close(ready_pipe[0]);

    struct timespec gap1 = {0, 30 * 1000000L};
    (void)nanosleep(&gap1, NULL);
    append_file_str(live_path, "CLOCK_STEP 0 5000000 realtime\n");

    struct timespec gap2 = {0, 50 * 1000000L};
    (void)nanosleep(&gap2, NULL);
    append_file_str(live_path, "PAUSE 150 230 1\n");

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    char trace[4096];
    CHECK(read_file_str(trace_path, trace, sizeof(trace)) > 0);
    CHECK(strstr(trace, "\"node_id\":\"n_mt\"") != NULL);
    CHECK(strstr(trace, "\"event\":\"clock_skew\",\"clock\":\"both\",\"ppm\":200000,\"start_ms\":20,\"end_ms\":120") != NULL);
    CHECK(strstr(trace, "\"event\":\"clock_step\",\"clock\":\"both\",\"delta_us\":500000") != NULL);
    CHECK(strstr(trace, "\"event\":\"clock_step\",\"clock\":\"realtime\",\"delta_us\":5000000") != NULL);
    CHECK(count_substr(trace, "\"event\":\"pause_enter\"") == 1);
    CHECK(count_substr(trace, "\"event\":\"pause_exit\"") == 1);
}

int main(int argc, char **argv) {
    (void)argc;
    const char *mode = getenv("TEST_SIMFAULTS_MODE");
    if (mode && mode[0] != '\0') {
        if (strcmp(mode, "fixed_realtime") == 0) {
            child_fixed_realtime();
            return 0;
        }
        if (strcmp(mode, "clock_math") == 0) {
            child_clock_math();
            return 0;
        }
        if (strcmp(mode, "condvar_clocks") == 0) {
            child_condvar_clocks();
            return 0;
        }
        if (strcmp(mode, "overlapping_pause") == 0) {
            child_overlapping_pause();
            return 0;
        }
        if (strcmp(mode, "live_reload") == 0) {
            child_live_reload();
            return 0;
        }
        if (strcmp(mode, "fork_safety") == 0) {
            child_fork_safety();
            return 0;
        }
        if (strcmp(mode, "mt_clock_stress") == 0) {
            child_mt_clock_stress();
            return 0;
        }
        if (strcmp(mode, "fd_epoll_accounting") == 0) {
            child_fd_epoll_accounting();
            return 0;
        }
        if (strcmp(mode, "sock_io_short_write") == 0) {
            child_sock_io_short_write();
            return 0;
        }
        if (strcmp(mode, "sock_io_errnos") == 0) {
            child_sock_io_errnos();
            return 0;
        }
        if (strcmp(mode, "cancel_safety") == 0) {
            child_cancel_safety();
            return 0;
        }
        if (strcmp(mode, "noop") == 0) {
            return 0;
        }
        fprintf(stderr, "Unknown TEST_SIMFAULTS_MODE=%s\n", mode);
        return 3;
    }

    /* 1. Direct C11 header parser tests. */
    test_ctl_parsers();

    /* 2. Spawn preloaded tests when libsimfaults_preload.so is available. */
    char so_path[PATH_MAX];
    CHECK(resolve_so_path(argv[0], so_path, sizeof(so_path)));

    char tmpdir_tmpl[] = "/tmp/test-simfaults-XXXXXX";
    char *tmpdir = mkdtemp(tmpdir_tmpl);
    CHECK(tmpdir != NULL);

    /* Case A: SIMFAULTS_FIXED_REALTIME_MS=1000 across all 4 realtime APIs + syscalls. */
    {
        struct childEnvSpec spec = {
            .mode = "fixed_realtime",
            .node_id = "n1",
            .origin_ns = "now",
            .fixed_rt_ms = "1000",
        };
        CHECK(spawn_preloaded(argv[0], so_path, &spec, NULL, 0) == 0);
    }

    /* Case B: CLOCK_SET + CLOCK_SKEW + CLOCK_STEP piecewise-linear math + trace JSONL. */
    {
        char cfg[PATH_MAX], trace[PATH_MAX];
        snprintf(cfg, sizeof(cfg), "%s/clock.cfg", tmpdir);
        snprintf(trace, sizeof(trace), "%s/clock_trace.jsonl", tmpdir);
        write_file_str(cfg,
                       "# Clock piecewise-linear test\n"
                       "CLOCK_SET 0 1000000\n"
                       "CLOCK_SKEW 0 100 500000 realtime\n"
                       "CLOCK_STEP 130 2000000 both\n"
                       "CLOCK_STEP 170 -500000 realtime\n"
                       "CLOCK_SKEW 200 280 -500000 realtime\n");
        struct childEnvSpec spec = {
            .mode = "clock_math",
            .node_id = "n1",
            .origin_ns = "now",
            .cfg_path = cfg,
            .trace_path = trace,
        };
        CHECK(spawn_preloaded(argv[0], so_path, &spec, NULL, 0) == 0);

        char buf[4096];
        CHECK(read_file_str(trace, buf, sizeof(buf)) > 0);
        CHECK(strstr(buf, "\"node_id\":\"n1\",\"event\":\"clock_set\",\"clock\":\"realtime\",\"wall_ms\":1000000") != NULL);
        CHECK(strstr(buf, "\"event\":\"clock_skew\",\"clock\":\"realtime\",\"ppm\":500000,\"start_ms\":0,\"end_ms\":100") != NULL);
        CHECK(strstr(buf, "\"event\":\"clock_step\",\"clock\":\"both\",\"delta_us\":2000000") != NULL);
        CHECK(strstr(buf, "\"event\":\"clock_step\",\"clock\":\"realtime\",\"delta_us\":-500000") != NULL);
        CHECK(strstr(buf, "\"event\":\"clock_skew\",\"clock\":\"realtime\",\"ppm\":-500000,\"start_ms\":200,\"end_ms\":280") != NULL);
    }

    /* Case C: pthread_cond_timedwait with BOTH CLOCK_REALTIME and CLOCK_MONOTONIC condvars. */
    {
        char cfg[PATH_MAX];
        snprintf(cfg, sizeof(cfg), "%s/cond.cfg", tmpdir);
        write_file_str(cfg,
                       "CLOCK_SET 0 1000000\n"
                       "CLOCK_STEP 0 5000000 monotonic\n");
        struct childEnvSpec spec = {
            .mode = "condvar_clocks",
            .node_id = "n1",
            .origin_ns = "now",
            .cfg_path = cfg,
        };
        CHECK(spawn_preloaded(argv[0], so_path, &spec, NULL, 0) == 0);
    }

    /* Case D: Overlapping pause merge ([50,150] + [100,220]) + freeze_monotonic=1 + trace. */
    {
        char cfg[PATH_MAX], trace[PATH_MAX];
        snprintf(cfg, sizeof(cfg), "%s/pause.cfg", tmpdir);
        snprintf(trace, sizeof(trace), "%s/pause_trace.jsonl", tmpdir);
        write_file_str(cfg,
                       "PAUSE 50 150 1\n"
                       "PAUSE 100 220 1\n");
        struct childEnvSpec spec = {
            .mode = "overlapping_pause",
            .node_id = "n2",
            .origin_ns = "now",
            .cfg_path = cfg,
            .trace_path = trace,
        };
        int64_t p0 = now_mono_ms();
        CHECK(spawn_preloaded(argv[0], so_path, &spec, NULL, 0) == 0);
        int64_t p1 = now_mono_ms();
        CHECK(p1 - p0 >= 220);

        char buf[4096];
        CHECK(read_file_str(trace, buf, sizeof(buf)) > 0);
        CHECK(count_substr(buf, "\"event\":\"pause_enter\"") == 1);
        CHECK(count_substr(buf, "\"event\":\"pause_exit\"") == 1);
        CHECK(strstr(buf, "\"node_id\":\"n2\",\"event\":\"pause_enter\",\"start_ms\":50,\"end_ms\":220,\"freeze_monotonic\":true") != NULL);
        CHECK(strstr(buf, "\"node_id\":\"n2\",\"event\":\"pause_exit\",\"start_ms\":50,\"end_ms\":220,\"freeze_monotonic\":true,\"duration_us\":") != NULL);
    }

    /* Case E: SIMFAULTS_LIVE dynamic append reload. */
    run_live_reload_test(argv[0], so_path, tmpdir);

    /* Case F: fork() lock safety & fork-child trace suppression (no duplicate clock_step). */
    {
        char fcfg[PATH_MAX], ftrace[PATH_MAX];
        snprintf(fcfg, sizeof(fcfg), "%s/fork_clock.cfg", tmpdir);
        snprintf(ftrace, sizeof(ftrace), "%s/fork_trace.jsonl", tmpdir);
        write_file_str(fcfg, "CLOCK_STEP 15 333000 realtime\n");
        struct childEnvSpec spec = {
            .mode = "fork_safety",
            .node_id = "n1",
            .origin_ns = "now",
            .cfg_path = fcfg,
            .trace_path = ftrace,
        };
        CHECK(spawn_preloaded(argv[0], so_path, &spec, NULL, 0) == 0);
        char buf[4096];
        CHECK(read_file_str(ftrace, buf, sizeof(buf)) > 0);
        CHECK(count_substr(buf, "\"delta_us\":333000") == 1);
    }

    /* Case G: Strict _exit(2) on unknown SIMFAULTS_NODE_MAP lookup (and valid wildcard/node pass). */
    {
        struct childEnvSpec ok_spec = {
            .mode = "noop",
            .node_id = "n1",
            .node_map = "n1=11.0.0.1,n2=11.0.0.2",
            .check_endpoints = "*,n1,n2",
            .origin_ns = "now",
        };
        CHECK(spawn_preloaded(argv[0], so_path, &ok_spec, NULL, 0) == 0);

        char errbuf[1024];
        struct childEnvSpec bad_node = {
            .mode = "noop",
            .node_id = "unknown_node",
            .node_map = "n1=11.0.0.1,n2=11.0.0.2",
            .origin_ns = "now",
        };
        int rc = spawn_preloaded(argv[0], so_path, &bad_node, errbuf, sizeof(errbuf));
        CHECK(rc == 2);
        CHECK(strstr(errbuf, "unknown") != NULL);

        struct childEnvSpec bad_ep = {
            .mode = "noop",
            .node_id = "n1",
            .node_map = "n1=11.0.0.1,n2=11.0.0.2",
            .check_endpoints = "*,bogus_peer",
            .origin_ns = "now",
        };
        rc = spawn_preloaded(argv[0], so_path, &bad_ep, errbuf, sizeof(errbuf));
        CHECK(rc == 2);
        CHECK(strstr(errbuf, "bogus_peer") != NULL);

        printf("PASS: test_simfaults (strict _exit(2) on unknown SIMFAULTS_NODE_MAP lookup)\n");
    }

    /* Case H: Rebooted incarnation deduplicates already-logged clock events while emitting
     * clock rules injected while the node was down between boots. */
    {
        char live_p[PATH_MAX], trace_p[PATH_MAX], origin_str[64];
        snprintf(live_p, sizeof(live_p), "%s/reboot.live", tmpdir);
        snprintf(trace_p, sizeof(trace_p), "%s/reboot_trace.jsonl", tmpdir);
        struct timespec now_m = {0, 0};
        CHECK(clock_gettime(CLOCK_MONOTONIC, &now_m) == 0);
        int64_t origin = (int64_t)now_m.tv_sec * 1000000000LL + (int64_t)now_m.tv_nsec - 500000000LL;
        snprintf(origin_str, sizeof(origin_str), "%" PRId64, origin);

        /* Rule 1 was already emitted by Boot 1; Rules 2 & 3 were appended while node was down. */
        write_file_str(trace_p,
                       "{\"t_us\":100000,\"node_id\":\"n1\",\"event\":\"clock_step\",\"clock\":\"realtime\",\"delta_us\":111000}\n");
        write_file_str(live_p,
                       "CLOCK_STEP 100 111000 realtime\n"
                       "CLOCK_STEP 200 -222000 realtime\n"
                       "CLOCK_SKEW 250 900 -50000 both\n");

        struct childEnvSpec boot2 = {
            .mode = "noop",
            .node_id = "n1",
            .origin_ns = origin_str,
            .live_path = live_p,
            .trace_path = trace_p,
            .boot_id = "2",
        };
        CHECK(spawn_preloaded(argv[0], so_path, &boot2, NULL, 0) == 0);

        /* Spawn Boot 3 too — nothing should be duplicated on a third boot! */
        struct childEnvSpec boot3 = boot2;
        boot3.boot_id = "3";
        CHECK(spawn_preloaded(argv[0], so_path, &boot3, NULL, 0) == 0);

        char buf[4096];
        CHECK(read_file_str(trace_p, buf, sizeof(buf)) > 0);
        CHECK(count_substr(buf, "\"delta_us\":111000") == 1);
        CHECK(count_substr(buf, "\"delta_us\":-222000") == 1);
        CHECK(count_substr(buf, "\"event\":\"clock_skew\",\"clock\":\"both\",\"ppm\":-50000,\"start_ms\":250,\"end_ms\":900}") == 1);
        printf("PASS: test_simfaults (reboot clock catch-up trace emission & deduplication)\n");
    }

    /* Case I: Multi-threaded clock fast-path & zero-starvation stress under concurrent
     * CLOCK_SKEW + CLOCK_STEP + live rule updates + PAUSE (3 spinners + main thread). */
    run_mt_clock_stress_test(argv[0], so_path, tmpdir);

    /* Case J: Syscall FD & epoll leak accounting (immediate fd_close_while_in_epoll trap,
     * clean DEL->close, epfd-close clearing, fork-child silence, listener shutdown exemption,
     * periodic + exit fd_epoll_summary). */
    {
        char ftrace[PATH_MAX], bug_fd_file[PATH_MAX];
        snprintf(ftrace, sizeof(ftrace), "%s/fd_epoll_trace.jsonl", tmpdir);
        snprintf(bug_fd_file, sizeof(bug_fd_file), "%s/bug_fd.txt", tmpdir);
        (void)unlink(ftrace);
        (void)unlink(bug_fd_file);

        CHECK(setenv("TEST_BUG_FD_FILE", bug_fd_file, 1) == 0);
        struct childEnvSpec spec = {
            .mode = "fd_epoll_accounting",
            .node_id = "n_fd",
            .origin_ns = "now",
            .trace_path = ftrace,
        };
        CHECK(spawn_preloaded(argv[0], so_path, &spec, NULL, 0) == 0);
        (void)unsetenv("TEST_BUG_FD_FILE");

        char bug_fd_str[32];
        CHECK(read_file_str(bug_fd_file, bug_fd_str, sizeof(bug_fd_str)) > 0);
        int bug_fd = atoi(bug_fd_str);
        CHECK(bug_fd >= 0);

        char trace[8192];
        CHECK(read_file_str(ftrace, trace, sizeof(trace)) > 0);
        CHECK(count_substr(trace, "\"event\":\"fd_close_while_in_epoll\"") == 1);
        char expected_trap[160];
        snprintf(expected_trap,
                 sizeof(expected_trap),
                 "\"node_id\":\"n_fd\",\"event\":\"fd_close_while_in_epoll\",\"fd\":%d}",
                 bug_fd);
        CHECK(strstr(trace, expected_trap) != NULL);

        CHECK(count_substr(trace, "\"event\":\"fd_epoll_summary\"") >= 2);
        CHECK(strstr(trace,
                     "\"node_id\":\"n_fd\",\"event\":\"fd_epoll_summary\","
                     "\"open_accepted_tcp_fds\":0,\"open_connect_tcp_fds\":0,"
                     "\"epoll_registered_fds\":0,\"total_accepts\":2,\"total_closes\":2,"
                     "\"close_while_in_epoll_count\":1}") != NULL);
    }

    /* Case K: Deterministic SOCK_IO_FAULT (short_write + pipe/SIMDISK_ADDR exemption +
     * live SOCK_IO_CLEAR + eagain + econnreset + epipe). */
    {
        /* Pick an unused ephemeral loopback port for simulated SIMDISK_ADDR exemption test. */
        uint16_t sd_port = 0;
        int probe_lfd = make_loopback_listener(&sd_port);
        CHECK(close(probe_lfd) == 0);

        char scfg[PATH_MAX], slive[PATH_MAX], strace[PATH_MAX];
        snprintf(scfg, sizeof(scfg), "%s/sock_short.cfg", tmpdir);
        snprintf(slive, sizeof(slive), "%s/sock_short.live", tmpdir);
        snprintf(strace, sizeof(strace), "%s/sock_short_trace.jsonl", tmpdir);
        (void)unlink(slive);
        (void)unlink(strace);
        write_file_str(scfg, "SOCK_IO_FAULT 0 5000 short_write 2 7\n");

        char sd_addr[64], sd_port_str[16];
        snprintf(sd_addr, sizeof(sd_addr), "127.0.0.1:%" PRIu16, sd_port);
        snprintf(sd_port_str, sizeof(sd_port_str), "%" PRIu16, sd_port);
        CHECK(setenv("SIMDISK_ADDR", sd_addr, 1) == 0);
        CHECK(setenv("TEST_SIMDISK_PORT", sd_port_str, 1) == 0);
        struct childEnvSpec short_spec = {
            .mode = "sock_io_short_write",
            .node_id = "n_sio",
            .origin_ns = "now",
            .cfg_path = scfg,
            .live_path = slive,
            .trace_path = strace,
        };
        CHECK(spawn_preloaded(argv[0], so_path, &short_spec, NULL, 0) == 0);
        (void)unsetenv("SIMDISK_ADDR");
        (void)unsetenv("TEST_SIMDISK_PORT");

        /* Only the 1 non-simdisk accepted TCP connection should be counted in total_accepts! */
        char strace_buf[4096];
        CHECK(read_file_str(strace, strace_buf, sizeof(strace_buf)) > 0);
        CHECK(strstr(strace_buf,
                     "\"open_accepted_tcp_fds\":0,\"open_connect_tcp_fds\":0,"
                     "\"epoll_registered_fds\":0,\"total_accepts\":1,\"total_closes\":1,"
                     "\"close_while_in_epoll_count\":0}") != NULL);

        const char *err_modes[3] = {"eagain", "econnreset", "epipe"};
        for (int mi = 0; mi < 3; mi++) {
            char ecfg[PATH_MAX];
            snprintf(ecfg, sizeof(ecfg), "%s/sock_%s.cfg", tmpdir, err_modes[mi]);
            char rule_line[128];
            snprintf(rule_line, sizeof(rule_line), "SOCK_IO_FAULT 0 5000 %s 2 0\n", err_modes[mi]);
            write_file_str(ecfg, rule_line);
            CHECK(setenv("TEST_SOCK_ERR_EXPECT", err_modes[mi], 1) == 0);
            struct childEnvSpec err_spec = {
                .mode = "sock_io_errnos",
                .node_id = "n_sio",
                .origin_ns = "now",
                .cfg_path = ecfg,
            };
            CHECK(spawn_preloaded(argv[0], so_path, &err_spec, NULL, 0) == 0);
            (void)unsetenv("TEST_SOCK_ERR_EXPECT");
        }
    }

    /* Case L: pthread_cancel() safety across SIMFAULTS_LIVE polling, PAUSE, and
     * genuine cancellation points (nanosleep). */
    {
        char clive[PATH_MAX], ctrace[PATH_MAX];
        snprintf(clive, sizeof(clive), "%s/cancel_safety.live", tmpdir);
        snprintf(ctrace, sizeof(ctrace), "%s/cancel_safety_trace.jsonl", tmpdir);
        (void)unlink(clive);
        (void)unlink(ctrace);
        write_file_str(clive, "");

        struct childEnvSpec cancel_spec = {
            .mode = "cancel_safety",
            .node_id = "n_cancel",
            .origin_ns = "now",
            .live_path = clive,
            .trace_path = ctrace,
        };
        CHECK(spawn_preloaded(argv[0], so_path, &cancel_spec, NULL, 0) == 0);

        char ctrace_buf[8192];
        CHECK(read_file_str(ctrace, ctrace_buf, sizeof(ctrace_buf)) > 0);
        CHECK(count_substr(ctrace_buf, "\"event\":\"pause_enter\"") == 1);
        CHECK(count_substr(ctrace_buf, "\"event\":\"pause_exit\"") == 1);
    }

    /* Cleanup temporary files. */
    char clean_path[PATH_MAX];
    const char *tmp_files[] = {
        "clock.cfg",
        "clock_trace.jsonl",
        "cond.cfg",
        "pause.cfg",
        "pause_trace.jsonl",
        "live.ctl",
        "live_trace.jsonl",
        "fork_clock.cfg",
        "fork_trace.jsonl",
        "reboot.live",
        "reboot_trace.jsonl",
        "mt_stress.cfg",
        "mt_stress.live",
        "mt_stress_trace.jsonl",
        "fd_epoll_trace.jsonl",
        "bug_fd.txt",
        "sock_short.cfg",
        "sock_short.live",
        "sock_short_trace.jsonl",
        "sock_eagain.cfg",
        "sock_econnreset.cfg",
        "sock_epipe.cfg",
        "cancel_safety.live",
        "cancel_safety_trace.jsonl",
    };
    for (size_t i = 0; i < sizeof(tmp_files) / sizeof(tmp_files[0]); i++) {
        snprintf(clean_path, sizeof(clean_path), "%s/%s", tmpdir, tmp_files[i]);
        (void)unlink(clean_path);
    }
    (void)rmdir(tmpdir);

    return 0;
}
