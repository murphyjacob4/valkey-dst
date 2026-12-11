/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/memfd.h>
#endif

#define SHADOW_COMPAT_MAX_FDS 65536
#define SHADOW_COMPAT_USEC_PER_SEC 1000000ULL

/* Deterministic 52-field /proc/self/stat snapshot (field 24 = 4096 RSS pages). */
static const char shadow_fake_proc_stat_line[] =
    "1000 (proc) R 1 1000 1000 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 "
    "67108864 4096 18446744073709551615 "
    "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";

/* Deterministic /proc/<self|pid>/smaps snapshot so fork CoW accounting does not
 * leak host Linux page-table / jemalloc layout jitter into INFO or logs. */
static const char shadow_fake_proc_smaps_body[] =
    "00400000-00401000 rw-p 00000000 00:00 0\n"
    "Size:              16384 kB\n"
    "Rss:               16384 kB\n"
    "Pss:               16384 kB\n"
    "Shared_Clean:          0 kB\n"
    "Shared_Dirty:          0 kB\n"
    "Private_Clean:         0 kB\n"
    "Private_Dirty:       256 kB\n"
    "AnonHugePages:         0 kB\n";

typedef int (*setsockopt_fn)(int, int, int, const void *, socklen_t);
typedef int (*getsockopt_fn)(int, int, int, void *, socklen_t *);
typedef int (*close_fn)(int);
typedef int (*dup_fn)(int);
typedef int (*dup2_fn)(int, int);
typedef int (*dup3_fn)(int, int, int);
typedef int (*open_fn)(const char *, int, ...);
typedef int (*open2_fn)(const char *, int);
typedef int (*openat_fn)(int, const char *, int, ...);
typedef int (*openat2_fn)(int, const char *, int);
typedef FILE *(*fopen_fn)(const char *, const char *);

struct shadowCompatFd {
    _Atomic uint64_t rcv_timeo_us;
    _Atomic uint64_t snd_timeo_us;
};

struct shadowCompatSyms {
    setsockopt_fn setsockopt_f;
    getsockopt_fn getsockopt_f;
    close_fn close_f;
    dup_fn dup_f;
    dup2_fn dup2_f;
    dup3_fn dup3_f;
    open_fn open_f;
    open_fn open64_f;
    open2_fn open_2_f;
    open2_fn open64_2_f;
    openat_fn openat_f;
    openat_fn openat64_f;
    openat2_fn openat_2_f;
    openat2_fn openat64_2_f;
    fopen_fn fopen_f;
    fopen_fn fopen64_f;
};

static struct shadowCompatState {
    struct shadowCompatSyms syms;
    struct shadowCompatFd fds[SHADOW_COMPAT_MAX_FDS];
} shadow_compat;

static pthread_once_t syms_once = PTHREAD_ONCE_INIT;

static void shadow_compat_resolve_syms(void) {
    shadow_compat.syms.setsockopt_f = (setsockopt_fn)dlsym(RTLD_NEXT, "setsockopt");
    shadow_compat.syms.getsockopt_f = (getsockopt_fn)dlsym(RTLD_NEXT, "getsockopt");
    shadow_compat.syms.close_f = (close_fn)dlsym(RTLD_NEXT, "close");
    shadow_compat.syms.dup_f = (dup_fn)dlsym(RTLD_NEXT, "dup");
    shadow_compat.syms.dup2_f = (dup2_fn)dlsym(RTLD_NEXT, "dup2");
    shadow_compat.syms.dup3_f = (dup3_fn)dlsym(RTLD_NEXT, "dup3");
    shadow_compat.syms.open_f = (open_fn)dlsym(RTLD_NEXT, "open");
    shadow_compat.syms.open64_f = (open_fn)dlsym(RTLD_NEXT, "open64");
    shadow_compat.syms.open_2_f = (open2_fn)dlsym(RTLD_NEXT, "__open_2");
    shadow_compat.syms.open64_2_f = (open2_fn)dlsym(RTLD_NEXT, "__open64_2");
    shadow_compat.syms.openat_f = (openat_fn)dlsym(RTLD_NEXT, "openat");
    shadow_compat.syms.openat64_f = (openat_fn)dlsym(RTLD_NEXT, "openat64");
    shadow_compat.syms.openat_2_f = (openat2_fn)dlsym(RTLD_NEXT, "__openat_2");
    shadow_compat.syms.openat64_2_f = (openat2_fn)dlsym(RTLD_NEXT, "__openat64_2");
    shadow_compat.syms.fopen_f = (fopen_fn)dlsym(RTLD_NEXT, "fopen");
    shadow_compat.syms.fopen64_f = (fopen_fn)dlsym(RTLD_NEXT, "fopen64");
}

static inline void shadow_compat_ensure_syms(void) {
    pthread_once(&syms_once, shadow_compat_resolve_syms);
}

__attribute__((constructor)) static void shadow_compat_init(void) {
    shadow_compat_ensure_syms();
}

static uint64_t timeval_pack_us(struct timeval tv) {
    if (tv.tv_sec < 0 || tv.tv_usec < 0) return 0;
    uint64_t sec = (uint64_t)tv.tv_sec;
    uint64_t usec = (uint64_t)tv.tv_usec;
    const uint64_t max_sec = UINT64_MAX / SHADOW_COMPAT_USEC_PER_SEC;
    if (sec > max_sec) return UINT64_MAX;
    uint64_t sec_us = sec * SHADOW_COMPAT_USEC_PER_SEC;
    if (usec > UINT64_MAX - sec_us) return UINT64_MAX;
    return sec_us + usec;
}

static struct timeval timeval_unpack_us(uint64_t us) {
    struct timeval tv;
    tv.tv_sec = (time_t)(us / SHADOW_COMPAT_USEC_PER_SEC);
    tv.tv_usec = (suseconds_t)(us % SHADOW_COMPAT_USEC_PER_SEC);
    return tv;
}

static void fd_slot_clear(int fd) {
    if (fd < 0 || fd >= SHADOW_COMPAT_MAX_FDS) return;
    atomic_store_explicit(&shadow_compat.fds[fd].rcv_timeo_us, 0, memory_order_relaxed);
    atomic_store_explicit(&shadow_compat.fds[fd].snd_timeo_us, 0, memory_order_relaxed);
}

static void fd_slot_copy(int oldfd, int newfd) {
    if (newfd < 0 || newfd >= SHADOW_COMPAT_MAX_FDS || oldfd == newfd) return;
    uint64_t rcv = 0;
    uint64_t snd = 0;
    if (oldfd >= 0 && oldfd < SHADOW_COMPAT_MAX_FDS) {
        rcv = atomic_load_explicit(&shadow_compat.fds[oldfd].rcv_timeo_us, memory_order_relaxed);
        snd = atomic_load_explicit(&shadow_compat.fds[oldfd].snd_timeo_us, memory_order_relaxed);
    }
    atomic_store_explicit(&shadow_compat.fds[newfd].rcv_timeo_us, rcv, memory_order_relaxed);
    atomic_store_explicit(&shadow_compat.fds[newfd].snd_timeo_us, snd, memory_order_relaxed);
}

static bool shadow_compat_force_fallback(void) {
    const char *v = getenv("SHADOW_COMPAT_FORCE_FALLBACK");
    return v != NULL && v[0] == '1' && v[1] == '\0';
}

static const char *shadow_compat_fake_proc_stat_env(void) {
    const char *v = getenv("SHADOW_COMPAT_FAKE_PROC_STAT");
    if (!v || v[0] == '\0' || (v[0] == '0' && v[1] == '\0')) return NULL;
    return v;
}

static int shadow_compat_open_synthetic_buf(const char *memfd_name, const char *buf, size_t len, int flags) {
    int fd = -1;
#ifdef SYS_memfd_create
    unsigned int mflags = (flags & O_CLOEXEC) ? MFD_CLOEXEC : 0u;
    fd = (int)syscall(SYS_memfd_create, memfd_name, mflags);
#else
    (void)memfd_name;
#endif
    if (fd < 0) {
        char tmpl[] = "/tmp/shadow-proc-stat-XXXXXX";
        fd = mkstemp(tmpl);
        if (fd < 0) return -1;
        (void)unlink(tmpl);
        if (flags & O_CLOEXEC) {
            (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
    }

    size_t rem = len;
    while (rem > 0) {
        ssize_t n = write(fd, buf, rem);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            shadow_compat.syms.close_f(fd);
            errno = saved;
            return -1;
        }
        buf += (size_t)n;
        rem -= (size_t)n;
    }

    if (lseek(fd, 0, SEEK_SET) < 0) {
        int saved = errno;
        shadow_compat.syms.close_f(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static bool is_proc_self_stat(const char *path) {
    return path != NULL && strcmp(path, "/proc/self/stat") == 0;
}

static bool is_proc_smaps(const char *path) {
    if (path == NULL) return false;
    if (strcmp(path, "/proc/self/smaps") == 0) return true;
    if (strncmp(path, "/proc/", 6) != 0) return false;
    const char *p = path + 6;
    if (*p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9') p++;
    return strcmp(p, "/smaps") == 0;
}

enum shadowFakeProcKind {
    FAKE_PROC_NONE = 0,
    FAKE_PROC_STAT = 1,
    FAKE_PROC_SMAPS = 2,
};

static enum shadowFakeProcKind classify_fake_proc(const char *path, const char **spec_out) {
    const char *spec = shadow_compat_fake_proc_stat_env();
    if (!spec) return FAKE_PROC_NONE;
    if (is_proc_self_stat(path)) {
        *spec_out = spec;
        return FAKE_PROC_STAT;
    }
    if (is_proc_smaps(path)) {
        *spec_out = spec;
        return FAKE_PROC_SMAPS;
    }
    return FAKE_PROC_NONE;
}

static int shadow_compat_open_fake_proc(enum shadowFakeProcKind kind, const char *spec, int flags) {
    if ((flags & O_ACCMODE) != O_RDONLY) {
        errno = EACCES;
        return -1;
    }
    if (kind == FAKE_PROC_SMAPS) {
        return shadow_compat_open_synthetic_buf(
            "shadow_proc_smaps", shadow_fake_proc_smaps_body, sizeof(shadow_fake_proc_smaps_body) - 1, flags);
    }
    if (strcmp(spec, "1") == 0) {
        return shadow_compat_open_synthetic_buf(
            "shadow_proc_stat", shadow_fake_proc_stat_line, sizeof(shadow_fake_proc_stat_line) - 1, flags);
    }
    return shadow_compat.syms.open_f(spec, O_RDONLY | (flags & O_CLOEXEC), 0);
}

int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    shadow_compat_ensure_syms();
    if (level == SOL_SOCKET && (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO)) {
        if (!optval) {
            errno = EFAULT;
            return -1;
        }
        if (optlen < (socklen_t)sizeof(struct timeval)) {
            errno = EINVAL;
            return -1;
        }
        struct timeval tv;
        memcpy(&tv, optval, sizeof(tv));
        if (tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1000000) {
            errno = EINVAL;
            return -1;
        }

        bool use_fallback = false;
        if (shadow_compat_force_fallback()) {
            int stype = 0;
            socklen_t slen = (socklen_t)sizeof(stype);
            if (shadow_compat.syms.getsockopt_f(sockfd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0) {
                return -1;
            }
            use_fallback = true;
        } else {
            int rc = shadow_compat.syms.setsockopt_f(sockfd, level, optname, optval, optlen);
            if (rc == 0) return 0;
            if (errno != ENOPROTOOPT) return rc;
            use_fallback = true;
        }

        if (use_fallback) {
            if (sockfd >= 0 && sockfd < SHADOW_COMPAT_MAX_FDS) {
                uint64_t packed = timeval_pack_us(tv);
                if (optname == SO_RCVTIMEO) {
                    atomic_store_explicit(&shadow_compat.fds[sockfd].rcv_timeo_us, packed, memory_order_relaxed);
                } else {
                    atomic_store_explicit(&shadow_compat.fds[sockfd].snd_timeo_us, packed, memory_order_relaxed);
                }
            }
            errno = 0;
            return 0;
        }
    }
    return shadow_compat.syms.setsockopt_f(sockfd, level, optname, optval, optlen);
}

int getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    shadow_compat_ensure_syms();
    if (level == SOL_SOCKET && (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO)) {
        bool use_fallback = false;
        if (shadow_compat_force_fallback()) {
            if (!optval || !optlen) {
                errno = EFAULT;
                return -1;
            }
            int stype = 0;
            socklen_t slen = (socklen_t)sizeof(stype);
            if (shadow_compat.syms.getsockopt_f(sockfd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0) {
                return -1;
            }
            use_fallback = true;
        } else {
            int rc = shadow_compat.syms.getsockopt_f(sockfd, level, optname, optval, optlen);
            if (rc == 0) return 0;
            if (errno != ENOPROTOOPT) return rc;
            use_fallback = true;
        }

        if (use_fallback) {
            if (!optval || !optlen) {
                errno = EFAULT;
                return -1;
            }
            if (*optlen < (socklen_t)sizeof(struct timeval)) {
                errno = EINVAL;
                return -1;
            }
            uint64_t packed = 0;
            if (sockfd >= 0 && sockfd < SHADOW_COMPAT_MAX_FDS) {
                packed = atomic_load_explicit(
                    (optname == SO_RCVTIMEO) ? &shadow_compat.fds[sockfd].rcv_timeo_us
                                             : &shadow_compat.fds[sockfd].snd_timeo_us,
                    memory_order_relaxed);
            }
            struct timeval tv = timeval_unpack_us(packed);
            memcpy(optval, &tv, sizeof(tv));
            *optlen = (socklen_t)sizeof(tv);
            errno = 0;
            return 0;
        }
    }
    return shadow_compat.syms.getsockopt_f(sockfd, level, optname, optval, optlen);
}

int close(int fd) {
    shadow_compat_ensure_syms();
    fd_slot_clear(fd);
    return shadow_compat.syms.close_f(fd);
}

int dup(int oldfd) {
    shadow_compat_ensure_syms();
    int newfd = shadow_compat.syms.dup_f(oldfd);
    if (newfd >= 0) fd_slot_copy(oldfd, newfd);
    return newfd;
}

int dup2(int oldfd, int newfd) {
    shadow_compat_ensure_syms();
    int r = shadow_compat.syms.dup2_f(oldfd, newfd);
    if (r >= 0) fd_slot_copy(oldfd, r);
    return r;
}

int dup3(int oldfd, int newfd, int flags) {
    shadow_compat_ensure_syms();
    int r = shadow_compat.syms.dup3_f(oldfd, newfd, flags);
    if (r >= 0) fd_slot_copy(oldfd, r);
    return r;
}

int open(const char *path, int flags, ...) {
    shadow_compat_ensure_syms();
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    return shadow_compat.syms.open_f(path, flags, mode);
}

int open64(const char *path, int flags, ...) {
    shadow_compat_ensure_syms();
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    open_fn fn = shadow_compat.syms.open64_f ? shadow_compat.syms.open64_f : shadow_compat.syms.open_f;
    return fn(path, flags, mode);
}

int __open_2(const char *path, int flags) {
    shadow_compat_ensure_syms();
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    if (shadow_compat.syms.open_2_f) return shadow_compat.syms.open_2_f(path, flags);
    return shadow_compat.syms.open_f(path, flags, 0);
}

int __open64_2(const char *path, int flags) {
    shadow_compat_ensure_syms();
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    if (shadow_compat.syms.open64_2_f) return shadow_compat.syms.open64_2_f(path, flags);
    open_fn fn = shadow_compat.syms.open64_f ? shadow_compat.syms.open64_f : shadow_compat.syms.open_f;
    return fn(path, flags, 0);
}

int openat(int dirfd, const char *path, int flags, ...) {
    shadow_compat_ensure_syms();
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    return shadow_compat.syms.openat_f(dirfd, path, flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    shadow_compat_ensure_syms();
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    openat_fn fn = shadow_compat.syms.openat64_f ? shadow_compat.syms.openat64_f : shadow_compat.syms.openat_f;
    return fn(dirfd, path, flags, mode);
}

int __openat_2(int dirfd, const char *path, int flags) {
    shadow_compat_ensure_syms();
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    if (shadow_compat.syms.openat_2_f) return shadow_compat.syms.openat_2_f(dirfd, path, flags);
    return shadow_compat.syms.openat_f(dirfd, path, flags, 0);
}

int __openat64_2(int dirfd, const char *path, int flags) {
    shadow_compat_ensure_syms();
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_open_fake_proc(kind, spec, flags);
    if (shadow_compat.syms.openat64_2_f) return shadow_compat.syms.openat64_2_f(dirfd, path, flags);
    openat_fn fn = shadow_compat.syms.openat64_f ? shadow_compat.syms.openat64_f : shadow_compat.syms.openat_f;
    return fn(dirfd, path, flags, 0);
}

static FILE *shadow_compat_fopen_fake_proc(enum shadowFakeProcKind kind,
                                           const char *spec,
                                           const char *mode,
                                           fopen_fn real_fn) {
    if (!mode || strpbrk(mode, "wa+") != NULL) {
        errno = EACCES;
        return NULL;
    }
    if (kind == FAKE_PROC_SMAPS || strcmp(spec, "1") == 0) {
        int flags = strchr(mode, 'e') ? O_CLOEXEC : 0;
        int fd = shadow_compat_open_fake_proc(kind, spec, O_RDONLY | flags);
        if (fd < 0) return NULL;
        FILE *fp = fdopen(fd, mode);
        if (!fp) {
            int saved = errno;
            shadow_compat.syms.close_f(fd);
            errno = saved;
            return NULL;
        }
        return fp;
    }
    return real_fn(spec, mode);
}

FILE *fopen(const char *path, const char *mode) {
    shadow_compat_ensure_syms();
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_fopen_fake_proc(kind, spec, mode, shadow_compat.syms.fopen_f);
    return shadow_compat.syms.fopen_f(path, mode);
}

FILE *fopen64(const char *path, const char *mode) {
    shadow_compat_ensure_syms();
    fopen_fn fn = shadow_compat.syms.fopen64_f ? shadow_compat.syms.fopen64_f : shadow_compat.syms.fopen_f;
    const char *spec = NULL;
    enum shadowFakeProcKind kind = classify_fake_proc(path, &spec);
    if (kind != FAKE_PROC_NONE) return shadow_compat_fopen_fake_proc(kind, spec, mode, fn);
    return fn(path, mode);
}
