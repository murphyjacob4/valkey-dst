/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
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

static void assert_tv_eq(struct timeval actual, long sec, long usec) {
    if (actual.tv_sec != sec || actual.tv_usec != usec) {
        fprintf(stderr, "FAIL: expected timeval {%ld, %ld}, got {%ld, %ld}\n",
                sec, usec, (long)actual.tv_sec, (long)actual.tv_usec);
        exit(1);
    }
}

struct forkStressCtx {
    int fd;
    atomic_bool running;
    atomic_bool ready;
};

static void *fork_stress_writer(void *arg) {
    struct forkStressCtx *ctx = (struct forkStressCtx *)arg;
    const struct timeval rcv_a = {1, 111111};
    const struct timeval rcv_b = {9, 500000};
    const struct timeval snd_a = {2, 222222};
    const struct timeval snd_b = {8, 500000};
    bool toggle = false;
    while (atomic_load_explicit(&ctx->running, memory_order_relaxed)) {
        const struct timeval *rcv = toggle ? &rcv_a : &rcv_b;
        const struct timeval *snd = toggle ? &snd_a : &snd_b;
        (void)setsockopt(ctx->fd, SOL_SOCKET, SO_RCVTIMEO, rcv, (socklen_t)sizeof(*rcv));
        (void)setsockopt(ctx->fd, SOL_SOCKET, SO_SNDTIMEO, snd, (socklen_t)sizeof(*snd));
        atomic_store_explicit(&ctx->ready, true, memory_order_release);
        toggle = !toggle;
    }
    return NULL;
}

static bool tv_matches_pair(struct timeval tv, bool fallback_mode, long sec_a, long usec_a, long sec_b, long usec_b) {
    if (fallback_mode) {
        return (tv.tv_sec == sec_a && tv.tv_usec == usec_a) || (tv.tv_sec == sec_b && tv.tv_usec == usec_b);
    }
    return (tv.tv_sec == sec_a && tv.tv_usec >= usec_a) || (tv.tv_sec == sec_b && tv.tv_usec >= usec_b);
}

static void test_sockopt_fork_safety(bool fallback_mode) {
    /* Deterministic fork: parent sets timeouts, child reads/dups/updates/closes. */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    int dup2_target = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(dup2_target >= 0);

    struct timeval rcv_set = {3, 120000};
    struct timeval snd_set = {5, 640000};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_set, (socklen_t)sizeof(rcv_set)) == 0);
    CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_set, (socklen_t)sizeof(snd_set)) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        alarm(10);
        struct timeval tv = {0, 0};
        socklen_t len = (socklen_t)sizeof(tv);
        if (getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) != 0) _exit(10);
        if (fallback_mode ? (tv.tv_sec != 3 || tv.tv_usec != 120000) : (tv.tv_sec != 3 || tv.tv_usec < 120000)) {
            _exit(11);
        }

        len = (socklen_t)sizeof(tv);
        if (getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) != 0) _exit(12);
        if (fallback_mode ? (tv.tv_sec != 5 || tv.tv_usec != 640000) : (tv.tv_sec != 5 || tv.tv_usec < 640000)) {
            _exit(13);
        }

        int fd_dup = dup(fd);
        if (fd_dup < 0) _exit(14);
        len = (socklen_t)sizeof(tv);
        if (getsockopt(fd_dup, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) != 0) _exit(15);
        if (fallback_mode ? (tv.tv_sec != 3 || tv.tv_usec != 120000) : (tv.tv_sec != 3 || tv.tv_usec < 120000)) {
            _exit(16);
        }

        if (dup2(fd, dup2_target) != dup2_target) _exit(17);
        len = (socklen_t)sizeof(tv);
        if (getsockopt(dup2_target, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) != 0) _exit(18);
        if (fallback_mode ? (tv.tv_sec != 5 || tv.tv_usec != 640000) : (tv.tv_sec != 5 || tv.tv_usec < 640000)) {
            _exit(19);
        }

        if (close(fd_dup) != 0 || close(dup2_target) != 0 || close(fd) != 0) _exit(20);
        _exit(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Parent's stored timeouts remain intact after child exits. */
    struct timeval tv = {0, 0};
    socklen_t len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 3, 120000);
    } else {
        CHECK(tv.tv_sec == 3 && tv.tv_usec >= 120000);
    }
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 5, 640000);
    } else {
        CHECK(tv.tv_sec == 5 && tv.tv_usec >= 640000);
    }

    CHECK(close(dup2_target) == 0);
    CHECK(close(fd) == 0);

    /* Concurrent-writer fork stress: lock-free atomics never deadlock or tear across fork(). */
    int stress_fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(stress_fd >= 0);
    int stress_target = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(stress_target >= 0);

    struct timeval init_rcv = {1, 111111};
    struct timeval init_snd = {2, 222222};
    CHECK(setsockopt(stress_fd, SOL_SOCKET, SO_RCVTIMEO, &init_rcv, (socklen_t)sizeof(init_rcv)) == 0);
    CHECK(setsockopt(stress_fd, SOL_SOCKET, SO_SNDTIMEO, &init_snd, (socklen_t)sizeof(init_snd)) == 0);

    struct forkStressCtx ctx = {.fd = stress_fd, .running = true, .ready = false};
    pthread_t writer;
    CHECK(pthread_create(&writer, NULL, fork_stress_writer, &ctx) == 0);
    while (!atomic_load_explicit(&ctx.ready, memory_order_acquire)) {
        /* Wait for writer thread to start hammering the FD slot. */
    }

    for (int i = 0; i < 16; i++) {
        pid_t cpid = fork();
        CHECK(cpid >= 0);
        if (cpid == 0) {
            alarm(10);
            struct timeval ctv = {0, 0};
            socklen_t clen = (socklen_t)sizeof(ctv);
            if (getsockopt(stress_fd, SOL_SOCKET, SO_RCVTIMEO, &ctv, &clen) != 0) _exit(30);
            if (!tv_matches_pair(ctv, fallback_mode, 1, 111111, 9, 500000)) _exit(31);

            clen = (socklen_t)sizeof(ctv);
            if (getsockopt(stress_fd, SOL_SOCKET, SO_SNDTIMEO, &ctv, &clen) != 0) _exit(32);
            if (!tv_matches_pair(ctv, fallback_mode, 2, 222222, 8, 500000)) _exit(33);

            int cdup = dup(stress_fd);
            if (cdup < 0) _exit(34);
            if (dup2(stress_fd, stress_target) != stress_target) _exit(35);
            if (fallback_mode) {
                struct timeval upd = {4, 500000};
                if (setsockopt(cdup, SOL_SOCKET, SO_RCVTIMEO, &upd, (socklen_t)sizeof(upd)) != 0) _exit(36);
                clen = (socklen_t)sizeof(ctv);
                if (getsockopt(cdup, SOL_SOCKET, SO_RCVTIMEO, &ctv, &clen) != 0) _exit(37);
                if (ctv.tv_sec != 4 || ctv.tv_usec != 500000) _exit(38);
            }
            if (close(cdup) != 0 || close(stress_target) != 0 || close(stress_fd) != 0) _exit(39);
            _exit(0);
        }
        int cstatus = 0;
        CHECK(waitpid(cpid, &cstatus, 0) == cpid);
        CHECK(WIFEXITED(cstatus) && WEXITSTATUS(cstatus) == 0);
    }

    atomic_store_explicit(&ctx.running, false, memory_order_relaxed);
    CHECK(pthread_join(writer, NULL) == 0);
    CHECK(close(stress_target) == 0);
    CHECK(close(stress_fd) == 0);
}

static void test_sockopt_suite(bool fallback_mode) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);

    /* Default timeouts are {0, 0}. */
    struct timeval tv = {99, 99};
    socklen_t len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    CHECK(len == (socklen_t)sizeof(tv));
    assert_tv_eq(tv, 0, 0);

    tv.tv_sec = 99;
    tv.tv_usec = 99;
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
    assert_tv_eq(tv, 0, 0);

    /* Validation: short optlen -> EINVAL. */
    uint32_t tiny = 0;
    errno = 0;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tiny, (socklen_t)sizeof(tiny)) == -1);
    CHECK(errno == EINVAL);

    /* Validation: tv_usec >= 1000000 -> EINVAL (fallback/shim) or EDOM (raw Linux). */
    struct timeval bad_hi = {1, 1000000};
    errno = 0;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bad_hi, (socklen_t)sizeof(bad_hi)) == -1);
    if (fallback_mode) {
        CHECK(errno == EINVAL);
    } else {
        CHECK(errno == EINVAL || errno == EDOM);
    }

    /* Validation: tv_usec < 0 -> EINVAL (fallback/shim) or EDOM (raw Linux). */
    struct timeval bad_lo = {1, -1};
    errno = 0;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &bad_lo, (socklen_t)sizeof(bad_lo)) == -1);
    if (fallback_mode) {
        CHECK(errno == EINVAL);
    } else {
        CHECK(errno == EINVAL || errno == EDOM);
    }

    /* Validation: negative tv_sec rejected in shim/fallback mode. */
    if (fallback_mode) {
        struct timeval bad_sec = {-1, 0};
        errno = 0;
        CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bad_sec, (socklen_t)sizeof(bad_sec)) == -1);
        CHECK(errno == EINVAL);

        /* Short getsockopt optlen in fallback mode -> EINVAL. */
        socklen_t small = 4;
        errno = 0;
        CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tiny, &small) == -1);
        CHECK(errno == EINVAL);
    }

    /* Non-socket FD returns ENOTSOCK. */
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    struct timeval good = {2, 250000};
    errno = 0;
    CHECK(setsockopt(pfd[0], SOL_SOCKET, SO_RCVTIMEO, &good, (socklen_t)sizeof(good)) == -1);
    CHECK(errno == ENOTSOCK);
    close(pfd[0]);
    close(pfd[1]);

    /* Set and get distinct SO_RCVTIMEO and SO_SNDTIMEO values. */
    struct timeval rcv_set = {3, 120000};
    struct timeval snd_set = {5, 640000};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_set, (socklen_t)sizeof(rcv_set)) == 0);
    CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_set, (socklen_t)sizeof(snd_set)) == 0);

    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 3, 120000);
    } else {
        /* Real Linux rounds up to jiffies. */
        CHECK(tv.tv_sec == 3 && tv.tv_usec >= 120000);
    }

    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 5, 640000);
    } else {
        CHECK(tv.tv_sec == 5 && tv.tv_usec >= 640000);
    }

    /* dup() copies stored timeouts. */
    int fd_dup = dup(fd);
    CHECK(fd_dup >= 0);
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd_dup, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 3, 120000);
    } else {
        CHECK(tv.tv_sec == 3 && tv.tv_usec >= 120000);
    }

    /* dup2() copies stored timeouts to a fresh target FD. */
    int fd_dup2_target = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd_dup2_target >= 0);
    CHECK(dup2(fd, fd_dup2_target) == fd_dup2_target);
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd_dup2_target, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 5, 640000);
    } else {
        CHECK(tv.tv_sec == 5 && tv.tv_usec >= 640000);
    }

    /* dup3() copies stored timeouts too. */
    int fd_dup3_target = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd_dup3_target >= 0);
    CHECK(dup3(fd, fd_dup3_target, O_CLOEXEC) == fd_dup3_target);
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(fd_dup3_target, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    if (fallback_mode) {
        assert_tv_eq(tv, 3, 120000);
    } else {
        CHECK(tv.tv_sec == 3 && tv.tv_usec >= 120000);
    }

    /* Close all and verify a newly opened socket reusing the FD number has clean {0, 0}. */
    int closed_fd = fd;
    CHECK(close(fd) == 0);
    CHECK(close(fd_dup) == 0);
    CHECK(close(fd_dup2_target) == 0);
    CHECK(close(fd_dup3_target) == 0);

    int reused = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(reused == closed_fd);
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(reused, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
    assert_tv_eq(tv, 0, 0);
    len = (socklen_t)sizeof(tv);
    CHECK(getsockopt(reused, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
    assert_tv_eq(tv, 0, 0);

    /* SO_LINGER is NOT intercepted/faked: native Linux still handles it directly. */
    struct linger lg = {.l_onoff = 1, .l_linger = 2};
    CHECK(setsockopt(reused, SOL_SOCKET, SO_LINGER, &lg, (socklen_t)sizeof(lg)) == 0);
    struct linger lg_out = {0, 0};
    socklen_t lg_len = (socklen_t)sizeof(lg_out);
    CHECK(getsockopt(reused, SOL_SOCKET, SO_LINGER, &lg_out, &lg_len) == 0);
    CHECK(lg_out.l_onoff != 0 && lg_out.l_linger == 2);

    /* Fallback boundary values & overflow clamping for packed microsecond storage. */
    if (fallback_mode) {
        struct timeval small_tv = {0, 1};
        CHECK(setsockopt(reused, SOL_SOCKET, SO_RCVTIMEO, &small_tv, (socklen_t)sizeof(small_tv)) == 0);
        len = (socklen_t)sizeof(tv);
        CHECK(getsockopt(reused, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
        assert_tv_eq(tv, 0, 1);

        struct timeval subsec_max = {0, 999999};
        CHECK(setsockopt(reused, SOL_SOCKET, SO_SNDTIMEO, &subsec_max, (socklen_t)sizeof(subsec_max)) == 0);
        len = (socklen_t)sizeof(tv);
        CHECK(getsockopt(reused, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
        assert_tv_eq(tv, 0, 999999);

        if (sizeof(time_t) >= 8) {
            const uint64_t max_sec = UINT64_MAX / 1000000ULL;
            const uint64_t max_rem = UINT64_MAX % 1000000ULL;

            struct timeval huge_sec = {(time_t)INT64_MAX, 500000};
            CHECK(setsockopt(reused, SOL_SOCKET, SO_RCVTIMEO, &huge_sec, (socklen_t)sizeof(huge_sec)) == 0);
            len = (socklen_t)sizeof(tv);
            CHECK(getsockopt(reused, SOL_SOCKET, SO_RCVTIMEO, &tv, &len) == 0);
            CHECK((uint64_t)tv.tv_sec == max_sec && (uint64_t)tv.tv_usec == max_rem);

            struct timeval near_max = {(time_t)max_sec, 999999};
            CHECK(setsockopt(reused, SOL_SOCKET, SO_SNDTIMEO, &near_max, (socklen_t)sizeof(near_max)) == 0);
            len = (socklen_t)sizeof(tv);
            CHECK(getsockopt(reused, SOL_SOCKET, SO_SNDTIMEO, &tv, &len) == 0);
            CHECK((uint64_t)tv.tv_sec == max_sec && (uint64_t)tv.tv_usec == max_rem);
        }
    }

    CHECK(close(reused) == 0);

    test_sockopt_fork_safety(fallback_mode);
}

static void verify_proc_stat_buf(const char *buf, long long expected_rss) {
    const char *rparen = strrchr(buf, ')');
    CHECK(rparen != NULL);

    /* Count fields after ')' (fields 3..52 => 50 fields, total 52). */
    const char *p = rparen + 1;
    int post_fields = 0;
    long long rss_field = -1;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') p++;
        post_fields++;
        int field_num = post_fields + 2; /* 1-based */
        if (field_num == 24) {
            char num[64];
            size_t nlen = (size_t)(p - start);
            CHECK(nlen < sizeof(num));
            memcpy(num, start, nlen);
            num[nlen] = '\0';
            char *end = NULL;
            rss_field = strtoll(num, &end, 10);
            CHECK(end && *end == '\0');
        }
    }
    CHECK(post_fields == 50);
    CHECK(rss_field == expected_rss);
}

static void read_fd_all(int fd, char *buf, size_t cap) {
    ssize_t n = read(fd, buf, cap - 1);
    CHECK(n > 0);
    buf[n] = '\0';
}

static void test_proc_stat_suite(long long expected_rss) {
    char buf[4096];

    /* open() */
    int fd = open("/proc/self/stat", O_RDONLY);
    CHECK(fd >= 0);
    read_fd_all(fd, buf, sizeof(buf));
    CHECK(close(fd) == 0);
    verify_proc_stat_buf(buf, expected_rss);

    /* open64() */
    fd = open64("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    int fd_flags = fcntl(fd, F_GETFD);
    CHECK(fd_flags >= 0 && (fd_flags & FD_CLOEXEC) != 0);
    read_fd_all(fd, buf, sizeof(buf));
    CHECK(close(fd) == 0);
    verify_proc_stat_buf(buf, expected_rss);

    /* openat() */
    fd = openat(AT_FDCWD, "/proc/self/stat", O_RDONLY);
    CHECK(fd >= 0);
    read_fd_all(fd, buf, sizeof(buf));
    CHECK(close(fd) == 0);
    verify_proc_stat_buf(buf, expected_rss);

    /* openat64() */
    fd = openat64(AT_FDCWD, "/proc/self/stat", O_RDONLY);
    CHECK(fd >= 0);
    read_fd_all(fd, buf, sizeof(buf));
    CHECK(close(fd) == 0);
    verify_proc_stat_buf(buf, expected_rss);

    /* Write mode rejected with EACCES. */
    errno = 0;
    CHECK(open("/proc/self/stat", O_WRONLY) == -1);
    CHECK(errno == EACCES);

    /* fopen() */
    FILE *fp = fopen("/proc/self/stat", "r");
    CHECK(fp != NULL);
    CHECK(fgets(buf, (int)sizeof(buf), fp) != NULL);
    CHECK(fclose(fp) == 0);
    verify_proc_stat_buf(buf, expected_rss);

    /* fopen64() */
    fp = fopen64("/proc/self/stat", "re");
    CHECK(fp != NULL);
    CHECK(fgets(buf, (int)sizeof(buf), fp) != NULL);
    CHECK(fclose(fp) == 0);
    verify_proc_stat_buf(buf, expected_rss);

    /* fopen write mode rejected with EACCES. */
    errno = 0;
    CHECK(fopen("/proc/self/stat", "w") == NULL);
    CHECK(errno == EACCES);
}

static size_t parse_smaps_kb(const char *buf, const char *field) {
    size_t flen = strlen(field);
    size_t total = 0;
    const char *p = buf;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > flen && strncmp(p, field, flen) == 0) {
            char line[256];
            CHECK(llen < sizeof(line));
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *k = strchr(line, 'k');
            if (k) {
                *k = '\0';
                total += (size_t)strtol(line + flen, NULL, 10) * 1024u;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return total;
}

static void test_proc_smaps_suite(void) {
    char buf[4096];

    /* /proc/self/smaps via fopen() (matching zmalloc_get_smap_bytes_by_field) */
    FILE *fp = fopen("/proc/self/smaps", "r");
    CHECK(fp != NULL);
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    CHECK(n > 0);
    buf[n] = '\0';
    CHECK(fclose(fp) == 0);
    CHECK(parse_smaps_kb(buf, "Private_Dirty:") == 256u * 1024u);
    CHECK(parse_smaps_kb(buf, "Rss:") == 16384u * 1024u);
    CHECK(parse_smaps_kb(buf, "AnonHugePages:") == 0u);

    /* /proc/<pid>/smaps via open() and fopen64() */
    int fd = open("/proc/4242/smaps", O_RDONLY);
    CHECK(fd >= 0);
    read_fd_all(fd, buf, sizeof(buf));
    CHECK(close(fd) == 0);
    CHECK(parse_smaps_kb(buf, "Private_Dirty:") == 256u * 1024u);

    fp = fopen64("/proc/4242/smaps", "re");
    CHECK(fp != NULL);
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    CHECK(n > 0);
    buf[n] = '\0';
    CHECK(fclose(fp) == 0);
    CHECK(parse_smaps_kb(buf, "Rss:") == 16384u * 1024u);

    /* Write mode rejected with EACCES. */
    errno = 0;
    CHECK(open("/proc/self/smaps", O_WRONLY) == -1);
    CHECK(errno == EACCES);
    errno = 0;
    CHECK(fopen("/proc/self/smaps", "w") == NULL);
    CHECK(errno == EACCES);
}

static void run_preloaded_child(const char *self_exe,
                                const char *so_path,
                                const char *mode,
                                const char *force_fb,
                                const char *fake_stat) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(setenv("LD_PRELOAD", so_path, 1) == 0);
        CHECK(setenv("LD_BIND_NOW", "1", 1) == 0);
        CHECK(setenv("TEST_SHADOW_COMPAT_MODE", mode, 1) == 0);
        if (force_fb) {
            CHECK(setenv("SHADOW_COMPAT_FORCE_FALLBACK", force_fb, 1) == 0);
        } else {
            CHECK(unsetenv("SHADOW_COMPAT_FORCE_FALLBACK") == 0);
        }
        if (fake_stat) {
            CHECK(setenv("SHADOW_COMPAT_FAKE_PROC_STAT", fake_stat, 1) == 0);
        } else {
            CHECK(unsetenv("SHADOW_COMPAT_FAKE_PROC_STAT") == 0);
        }
        execl(self_exe, self_exe, (char *)NULL);
        perror("execl");
        _exit(127);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static bool resolve_so_path(const char *argv0, char *out, size_t cap) {
    const char *env_so = getenv("SHADOW_COMPAT_SO");
    if (env_so && env_so[0] != '\0') {
        snprintf(out, cap, "%s", env_so);
        return access(out, R_OK) == 0;
    }

    char copy[PATH_MAX];
    snprintf(copy, sizeof(copy), "%s", argv0);
    char *dir = dirname(copy);
    int n = snprintf(out, cap, "%s/libshadow_compat.so", dir);
    if (n > 0 && (size_t)n < cap && access(out, R_OK) == 0) return true;
    return false;
}

int main(int argc, char **argv) {
    (void)argc;
    const char *mode = getenv("TEST_SHADOW_COMPAT_MODE");
    if (mode && mode[0] != '\0') {
        if (strcmp(mode, "fallback_memfd") == 0) {
            test_sockopt_suite(true);
            test_proc_stat_suite(4096);
            test_proc_smaps_suite();
            printf("PASS: test_shadow_compat (preloaded fallback + synthetic /proc/self/stat & smaps)\n");
            return 0;
        }
        if (strcmp(mode, "custom_stat_file") == 0) {
            test_proc_stat_suite(8192);
            printf("PASS: test_shadow_compat (preloaded custom /proc/self/stat file)\n");
            return 0;
        }
        if (strcmp(mode, "passthrough") == 0) {
            test_sockopt_suite(false);
            printf("PASS: test_shadow_compat (preloaded native passthrough)\n");
            return 0;
        }
        fprintf(stderr, "Unknown TEST_SHADOW_COMPAT_MODE=%s\n", mode);
        return 2;
    }

    /* If invoked directly with LD_PRELOAD + env knobs already set by caller, run them in-place. */
    const char *fb_env = getenv("SHADOW_COMPAT_FORCE_FALLBACK");
    const char *stat_env = getenv("SHADOW_COMPAT_FAKE_PROC_STAT");
    bool caller_forced_fb = fb_env && strcmp(fb_env, "1") == 0;
    bool caller_fake_stat = stat_env && stat_env[0] != '\0' && strcmp(stat_env, "0") != 0;
    if (caller_forced_fb || caller_fake_stat) {
        test_sockopt_suite(caller_forced_fb);
        if (caller_fake_stat && strcmp(stat_env, "1") == 0) {
            test_proc_stat_suite(4096);
        }
        printf("PASS: test_shadow_compat (direct caller-configured env)\n");
        return 0;
    }

    /* Native direct run without preload. */
    test_sockopt_suite(false);
    printf("PASS: test_shadow_compat (direct native Linux)\n");

    /* Spawn preloaded verification children when libshadow_compat.so is available. */
    char so_path[PATH_MAX];
    if (resolve_so_path(argv[0], so_path, sizeof(so_path))) {
        run_preloaded_child(argv[0], so_path, "fallback_memfd", "1", "1");
        run_preloaded_child(argv[0], so_path, "passthrough", NULL, NULL);

        /* Custom synthetic /proc/self/stat file path test. */
        char stat_tmpl[] = "/tmp/test-shadow-compat-stat-XXXXXX";
        int sfd = mkstemp(stat_tmpl);
        CHECK(sfd >= 0);
        const char *custom_line =
            "2000 (custom) R 1 2000 2000 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 "
            "67108864 8192 18446744073709551615 "
            "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        ssize_t written = write(sfd, custom_line, strlen(custom_line));
        CHECK(written == (ssize_t)strlen(custom_line));
        CHECK(close(sfd) == 0);

        run_preloaded_child(argv[0], so_path, "custom_stat_file", NULL, stat_tmpl);
        (void)unlink(stat_tmpl);
    }

    return 0;
}
