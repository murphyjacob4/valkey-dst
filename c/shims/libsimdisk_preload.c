/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE

#include "simdisk_wire.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef IOV_MAX
#define IOV_MAX 1024
#endif

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

#define SIMDISK_MAX_TRACKED_FDS 65536
#define SIMDISK_MAX_TRACKED_DIRS 1024
#define SIMDISK_MAX_INTERNAL_FDS 128
#define SIMDISK_SYNTH_DEV ((dev_t)0x5344u)
#define SIMDISK_STACK_IO_BUF 16384
#define SIMDISK_STDIO_FLUSH_BYTES 512u
#define SIMDISK_REMOTE_OFF_UNKNOWN UINT64_MAX

/* --------------------------------------------------------------------------
 * Real libc function pointer table (resolved via dlsym(RTLD_NEXT, ...))
 * -------------------------------------------------------------------------- */

typedef int (*open_fn)(const char *, int, ...);
typedef int (*open2_fn)(const char *, int);
typedef int (*openat_fn)(int, const char *, int, ...);
typedef int (*openat2_fn)(int, const char *, int);
typedef int (*creat_fn)(const char *, mode_t);
typedef int (*close_fn)(int);
typedef int (*dup_fn)(int);
typedef int (*dup2_fn)(int, int);
typedef int (*dup3_fn)(int, int, int);
typedef ssize_t (*read_fn)(int, void *, size_t);
typedef ssize_t (*pread_fn)(int, void *, size_t, off_t);
typedef ssize_t (*pread64_fn)(int, void *, size_t, off64_t);
typedef ssize_t (*readv_fn)(int, const struct iovec *, int);
typedef ssize_t (*write_fn)(int, const void *, size_t);
typedef ssize_t (*pwrite_fn)(int, const void *, size_t, off_t);
typedef ssize_t (*pwrite64_fn)(int, const void *, size_t, off64_t);
typedef ssize_t (*writev_fn)(int, const struct iovec *, int);
typedef off_t (*lseek_fn)(int, off_t, int);
typedef off64_t (*lseek64_fn)(int, off64_t, int);
typedef int (*truncate_fn)(const char *, off_t);
typedef int (*truncate64_fn)(const char *, off64_t);
typedef int (*ftruncate_fn)(int, off_t);
typedef int (*ftruncate64_fn)(int, off64_t);
typedef int (*fsync_fn)(int);
typedef int (*fdatasync_fn)(int);
typedef int (*sync_file_range_fn)(int, off64_t, off64_t, unsigned int);
typedef int (*posix_fadvise_fn)(int, off_t, off_t, int);
typedef int (*posix_fadvise64_fn)(int, off64_t, off64_t, int);
typedef int (*flock_fn)(int, int);
typedef int (*rename_fn)(const char *, const char *);
typedef int (*renameat_fn)(int, const char *, int, const char *);
typedef int (*renameat2_fn)(int, const char *, int, const char *, unsigned int);
typedef int (*unlink_fn)(const char *);
typedef int (*unlinkat_fn)(int, const char *, int);
typedef int (*mkdir_fn)(const char *, mode_t);
typedef int (*mkdirat_fn)(int, const char *, mode_t);
typedef int (*rmdir_fn)(const char *);
typedef DIR *(*opendir_fn)(const char *);
typedef DIR *(*fdopendir_fn)(int);
typedef struct dirent *(*readdir_fn)(DIR *);
typedef struct dirent64 *(*readdir64_fn)(DIR *);
typedef int (*closedir_fn)(DIR *);
typedef int (*dirfd_fn)(DIR *);
typedef void (*rewinddir_fn)(DIR *);
typedef int (*access_fn)(const char *, int);
typedef int (*faccessat_fn)(int, const char *, int, int);
typedef int (*chdir_fn)(const char *);
typedef int (*fchdir_fn)(int);
typedef char *(*getcwd_fn)(char *, size_t);
typedef int (*stat_fn)(const char *, struct stat *);
typedef int (*stat64_fn)(const char *, struct stat64 *);
typedef int (*lstat_fn)(const char *, struct stat *);
typedef int (*lstat64_fn)(const char *, struct stat64 *);
typedef int (*fstat_fn)(int, struct stat *);
typedef int (*fstat64_fn)(int, struct stat64 *);
typedef int (*fstatat_fn)(int, const char *, struct stat *, int);
typedef int (*fstatat64_fn)(int, const char *, struct stat64 *, int);
typedef int (*xstat_fn)(int, const char *, struct stat *);
typedef int (*xstat64_fn)(int, const char *, struct stat64 *);
typedef int (*fxstat_fn)(int, int, struct stat *);
typedef int (*fxstat64_fn)(int, int, struct stat64 *);
typedef int (*fxstatat_fn)(int, int, const char *, struct stat *, int);
typedef int (*fxstatat64_fn)(int, int, const char *, struct stat64 *, int);
typedef FILE *(*fopen_fn)(const char *, const char *);
typedef FILE *(*fdopen_fn)(int, const char *);
typedef size_t (*fread_fn)(void *, size_t, size_t, FILE *);
typedef size_t (*fwrite_fn)(const void *, size_t, size_t, FILE *);
typedef int (*fflush_fn)(FILE *);
typedef int (*fclose_fn)(FILE *);
typedef int (*fseek_fn)(FILE *, long, int);
typedef int (*fseeko_fn)(FILE *, off_t, int);
typedef int (*fseeko64_fn)(FILE *, off64_t, int);
typedef off_t (*ftello_fn)(FILE *);
typedef void (*rewind_fn)(FILE *);

struct simdiskRealSyms {
    open_fn open_f;
    open_fn open64_f;
    open2_fn open_2_f;
    open2_fn open64_2_f;
    openat_fn openat_f;
    openat_fn openat64_f;
    openat2_fn openat_2_f;
    openat2_fn openat64_2_f;
    creat_fn creat_f;
    creat_fn creat64_f;
    close_fn close_f;
    dup_fn dup_f;
    dup2_fn dup2_f;
    dup3_fn dup3_f;
    read_fn read_f;
    pread_fn pread_f;
    pread64_fn pread64_f;
    readv_fn readv_f;
    write_fn write_f;
    pwrite_fn pwrite_f;
    pwrite64_fn pwrite64_f;
    writev_fn writev_f;
    lseek_fn lseek_f;
    lseek64_fn lseek64_f;
    truncate_fn truncate_f;
    truncate64_fn truncate64_f;
    ftruncate_fn ftruncate_f;
    ftruncate64_fn ftruncate64_f;
    fsync_fn fsync_f;
    fdatasync_fn fdatasync_f;
    sync_file_range_fn sync_file_range_f;
    posix_fadvise_fn posix_fadvise_f;
    posix_fadvise64_fn posix_fadvise64_f;
    flock_fn flock_f;
    rename_fn rename_f;
    renameat_fn renameat_f;
    renameat2_fn renameat2_f;
    unlink_fn unlink_f;
    unlinkat_fn unlinkat_f;
    mkdir_fn mkdir_f;
    mkdirat_fn mkdirat_f;
    rmdir_fn rmdir_f;
    opendir_fn opendir_f;
    fdopendir_fn fdopendir_f;
    readdir_fn readdir_f;
    readdir64_fn readdir64_f;
    closedir_fn closedir_f;
    dirfd_fn dirfd_f;
    rewinddir_fn rewinddir_f;
    access_fn access_f;
    faccessat_fn faccessat_f;
    chdir_fn chdir_f;
    fchdir_fn fchdir_f;
    getcwd_fn getcwd_f;
    stat_fn stat_f;
    stat64_fn stat64_f;
    lstat_fn lstat_f;
    lstat64_fn lstat64_f;
    fstat_fn fstat_f;
    fstat64_fn fstat64_f;
    fstatat_fn fstatat_f;
    fstatat64_fn fstatat64_f;
    xstat_fn xstat_f;
    xstat64_fn xstat64_f;
    xstat_fn lxstat_f;
    xstat64_fn lxstat64_f;
    fxstat_fn fxstat_f;
    fxstat64_fn fxstat64_f;
    fxstatat_fn fxstatat_f;
    fxstatat64_fn fxstatat64_f;
    fopen_fn fopen_f;
    fopen_fn fopen64_f;
    fdopen_fn fdopen_f;
    fread_fn fread_f;
    fwrite_fn fwrite_f;
    fflush_fn fflush_f;
    fclose_fn fclose_f;
    fseek_fn fseek_f;
    fseeko_fn fseeko_f;
    fseeko64_fn fseeko64_f;
    ftello_fn ftello_f;
    rewind_fn rewind_f;
};

/* --------------------------------------------------------------------------
 * Per-FD, per-DIR, and global/thread-local state
 * -------------------------------------------------------------------------- */

enum simdiskFdKind {
    FD_UNUSED = 0,
    FD_RAW = 1,
    FD_STDIO_BACKED = 2
};

struct simdiskFdEntry {
    int kind;
    uint64_t ofd_id;
    uint64_t ino;
    int is_dir;
    int is_aof_incr;
    int is_aof_dir;
    int is_nodes_conf;
    int writable;
    int append;
    int last_was_read;
    FILE *fp;
    uint64_t synced_off;
    uint64_t remote_size;
    uint64_t remote_off;
    char *dir_rel_path; /* Non-NULL only when is_dir != 0 */
};

struct simdiskDirentItem {
    uint64_t ino;
    uint8_t is_dir;
    char name[NAME_MAX + 1];
};

struct simdiskDirHandle {
    int fd;
    size_t count;
    size_t idx;
    struct simdiskDirentItem *items;
    struct dirent cur_ent;
    struct dirent64 cur_ent64;
};

struct simdiskRpcConn {
    int fd;
    int slot_idx;
    pid_t owner_pid;
    uint64_t next_req_id;
};

struct simdiskState {
    struct simdiskRealSyms syms;
    int syms_ready;
    int enabled;
    int planted_skip_aof_fdatasync;
    int planted_skip_manifest_dir_fsync;
    int planted_skip_nodes_conf_fsync;
    char simdisk_dir[PATH_MAX];
    size_t simdisk_dir_len;
    char scratch_dir[PATH_MAX];
    char node_id[128];
    uint32_t incarnation_id;
    struct sockaddr_in server_addr;
    int server_addr_ready;
    char tracked_cwd[PATH_MAX];
    int tracked_cwd_valid;
    pthread_mutex_t fd_table_lock;
    pthread_mutex_t dir_table_lock;
    pthread_mutex_t cwd_lock;
    pthread_key_t tls_conn_key;
    int tls_key_ready;
    _Atomic uint64_t scratch_seq;
    _Atomic int sentinel_fd;
    _Atomic int internal_rpc_fds[SIMDISK_MAX_INTERNAL_FDS];
    _Atomic pid_t root_pid;
    _Atomic pid_t current_pid;
    _Atomic pid_t parent_pid;
    _Atomic int is_fork_child;
    struct simdiskFdEntry fd_table[SIMDISK_MAX_TRACKED_FDS];
    struct simdiskDirHandle *dir_table[SIMDISK_MAX_TRACKED_DIRS];
};

static struct simdiskState simdisk_state = {
    .fd_table_lock = PTHREAD_MUTEX_INITIALIZER,
    .dir_table_lock = PTHREAD_MUTEX_INITIALIZER,
    .cwd_lock = PTHREAD_MUTEX_INITIALIZER,
};

static pthread_once_t syms_once = PTHREAD_ONCE_INIT;
static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static __thread struct simdiskRpcConn tls_conn = {-1, -1, 0, 1};
static __thread int in_preload = 0;

/* Forward declarations for glibc <2.33 compat stat interposers. */
int __xstat(int ver, const char *path, struct stat *buf);
int __xstat64(int ver, const char *path, struct stat64 *buf);
int __lxstat(int ver, const char *path, struct stat *buf);
int __lxstat64(int ver, const char *path, struct stat64 *buf);
int __fxstat(int ver, int fd, struct stat *buf);
int __fxstat64(int ver, int fd, struct stat64 *buf);
int __fxstatat(int ver, int dirfd, const char *path, struct stat *buf, int flags);
int __fxstatat64(int ver, int dirfd, const char *path, struct stat64 *buf, int flags);
int __open_2(const char *path, int flags);
int __open64_2(const char *path, int flags);
int __openat_2(int dirfd, const char *path, int flags);
int __openat64_2(int dirfd, const char *path, int flags);

/* --------------------------------------------------------------------------
 * Symbol resolution
 * -------------------------------------------------------------------------- */

static void *resolve_next_sym(const char *name) {
    return dlsym(RTLD_NEXT, name);
}

static void simdisk_resolve_syms_once(void) {
    struct simdiskRealSyms *s = &simdisk_state.syms;
    in_preload++;
    s->open_f = (open_fn)resolve_next_sym("open");
    s->open64_f = (open_fn)resolve_next_sym("open64");
    s->open_2_f = (open2_fn)resolve_next_sym("__open_2");
    s->open64_2_f = (open2_fn)resolve_next_sym("__open64_2");
    s->openat_f = (openat_fn)resolve_next_sym("openat");
    s->openat64_f = (openat_fn)resolve_next_sym("openat64");
    s->openat_2_f = (openat2_fn)resolve_next_sym("__openat_2");
    s->openat64_2_f = (openat2_fn)resolve_next_sym("__openat64_2");
    s->creat_f = (creat_fn)resolve_next_sym("creat");
    s->creat64_f = (creat_fn)resolve_next_sym("creat64");
    s->close_f = (close_fn)resolve_next_sym("close");
    s->dup_f = (dup_fn)resolve_next_sym("dup");
    s->dup2_f = (dup2_fn)resolve_next_sym("dup2");
    s->dup3_f = (dup3_fn)resolve_next_sym("dup3");
    s->read_f = (read_fn)resolve_next_sym("read");
    s->pread_f = (pread_fn)resolve_next_sym("pread");
    s->pread64_f = (pread64_fn)resolve_next_sym("pread64");
    s->readv_f = (readv_fn)resolve_next_sym("readv");
    s->write_f = (write_fn)resolve_next_sym("write");
    s->pwrite_f = (pwrite_fn)resolve_next_sym("pwrite");
    s->pwrite64_f = (pwrite64_fn)resolve_next_sym("pwrite64");
    s->writev_f = (writev_fn)resolve_next_sym("writev");
    s->lseek_f = (lseek_fn)resolve_next_sym("lseek");
    s->lseek64_f = (lseek64_fn)resolve_next_sym("lseek64");
    s->truncate_f = (truncate_fn)resolve_next_sym("truncate");
    s->truncate64_f = (truncate64_fn)resolve_next_sym("truncate64");
    s->ftruncate_f = (ftruncate_fn)resolve_next_sym("ftruncate");
    s->ftruncate64_f = (ftruncate64_fn)resolve_next_sym("ftruncate64");
    s->fsync_f = (fsync_fn)resolve_next_sym("fsync");
    s->fdatasync_f = (fdatasync_fn)resolve_next_sym("fdatasync");
    s->sync_file_range_f = (sync_file_range_fn)resolve_next_sym("sync_file_range");
    s->posix_fadvise_f = (posix_fadvise_fn)resolve_next_sym("posix_fadvise");
    s->posix_fadvise64_f = (posix_fadvise64_fn)resolve_next_sym("posix_fadvise64");
    s->flock_f = (flock_fn)resolve_next_sym("flock");
    s->rename_f = (rename_fn)resolve_next_sym("rename");
    s->renameat_f = (renameat_fn)resolve_next_sym("renameat");
    s->renameat2_f = (renameat2_fn)resolve_next_sym("renameat2");
    s->unlink_f = (unlink_fn)resolve_next_sym("unlink");
    s->unlinkat_f = (unlinkat_fn)resolve_next_sym("unlinkat");
    s->mkdir_f = (mkdir_fn)resolve_next_sym("mkdir");
    s->mkdirat_f = (mkdirat_fn)resolve_next_sym("mkdirat");
    s->rmdir_f = (rmdir_fn)resolve_next_sym("rmdir");
    s->opendir_f = (opendir_fn)resolve_next_sym("opendir");
    s->fdopendir_f = (fdopendir_fn)resolve_next_sym("fdopendir");
    s->readdir_f = (readdir_fn)resolve_next_sym("readdir");
    s->readdir64_f = (readdir64_fn)resolve_next_sym("readdir64");
    s->closedir_f = (closedir_fn)resolve_next_sym("closedir");
    s->dirfd_f = (dirfd_fn)resolve_next_sym("dirfd");
    s->rewinddir_f = (rewinddir_fn)resolve_next_sym("rewinddir");
    s->access_f = (access_fn)resolve_next_sym("access");
    s->faccessat_f = (faccessat_fn)resolve_next_sym("faccessat");
    s->chdir_f = (chdir_fn)resolve_next_sym("chdir");
    s->fchdir_f = (fchdir_fn)resolve_next_sym("fchdir");
    s->getcwd_f = (getcwd_fn)resolve_next_sym("getcwd");
    s->stat_f = (stat_fn)resolve_next_sym("stat");
    s->stat64_f = (stat64_fn)resolve_next_sym("stat64");
    s->lstat_f = (lstat_fn)resolve_next_sym("lstat");
    s->lstat64_f = (lstat64_fn)resolve_next_sym("lstat64");
    s->fstat_f = (fstat_fn)resolve_next_sym("fstat");
    s->fstat64_f = (fstat64_fn)resolve_next_sym("fstat64");
    s->fstatat_f = (fstatat_fn)resolve_next_sym("fstatat");
    s->fstatat64_f = (fstatat64_fn)resolve_next_sym("fstatat64");
    s->xstat_f = (xstat_fn)resolve_next_sym("__xstat");
    s->xstat64_f = (xstat64_fn)resolve_next_sym("__xstat64");
    s->lxstat_f = (xstat_fn)resolve_next_sym("__lxstat");
    s->lxstat64_f = (xstat64_fn)resolve_next_sym("__lxstat64");
    s->fxstat_f = (fxstat_fn)resolve_next_sym("__fxstat");
    s->fxstat64_f = (fxstat64_fn)resolve_next_sym("__fxstat64");
    s->fxstatat_f = (fxstatat_fn)resolve_next_sym("__fxstatat");
    s->fxstatat64_f = (fxstatat64_fn)resolve_next_sym("__fxstatat64");
    s->fopen_f = (fopen_fn)resolve_next_sym("fopen");
    s->fopen64_f = (fopen_fn)resolve_next_sym("fopen64");
    s->fdopen_f = (fdopen_fn)resolve_next_sym("fdopen");
    s->fread_f = (fread_fn)resolve_next_sym("fread");
    s->fwrite_f = (fwrite_fn)resolve_next_sym("fwrite");
    s->fflush_f = (fflush_fn)resolve_next_sym("fflush");
    s->fclose_f = (fclose_fn)resolve_next_sym("fclose");
    s->fseek_f = (fseek_fn)resolve_next_sym("fseek");
    s->fseeko_f = (fseeko_fn)resolve_next_sym("fseeko");
    s->fseeko64_f = (fseeko64_fn)resolve_next_sym("fseeko64");
    s->ftello_f = (ftello_fn)resolve_next_sym("ftello");
    s->rewind_f = (rewind_fn)resolve_next_sym("rewind");
    simdisk_state.syms_ready = 1;
    in_preload--;
}

static void simdisk_ensure_syms(void) {
    if (!simdisk_state.syms_ready) {
        pthread_once(&syms_once, simdisk_resolve_syms_once);
    }
}

/* --------------------------------------------------------------------------
 * Path normalization & boundary detection
 * -------------------------------------------------------------------------- */

static int normalize_abs_path(const char *raw, char *out, size_t out_cap) {
    if (!raw || raw[0] != '/' || out_cap < 2) return -1;

    const char *segs[512];
    size_t seg_lens[512];
    size_t depth = 0;

    const char *p = raw;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != '/') p++;
        size_t len = (size_t)(p - start);
        if (len == 1 && start[0] == '.') {
            continue;
        }
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            if (depth > 0) depth--;
            continue;
        }
        if (depth >= 512) return -1;
        segs[depth] = start;
        seg_lens[depth] = len;
        depth++;
    }

    if (depth == 0) {
        out[0] = '/';
        out[1] = '\0';
        return 0;
    }

    size_t pos = 0;
    for (size_t i = 0; i < depth; i++) {
        if (pos + 1 + seg_lens[i] >= out_cap) return -1;
        out[pos++] = '/';
        memcpy(out + pos, segs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out[pos] = '\0';
    return 0;
}

static int simdisk_get_cwd(char *out, size_t out_cap) {
    pthread_mutex_lock(&simdisk_state.cwd_lock);
    if (!simdisk_state.tracked_cwd_valid) {
        char buf[PATH_MAX];
        if (simdisk_state.syms.getcwd_f && simdisk_state.syms.getcwd_f(buf, sizeof(buf)) != NULL &&
            normalize_abs_path(buf, simdisk_state.tracked_cwd, sizeof(simdisk_state.tracked_cwd)) == 0) {
            simdisk_state.tracked_cwd_valid = 1;
        } else {
            simdisk_state.tracked_cwd[0] = '/';
            simdisk_state.tracked_cwd[1] = '\0';
            simdisk_state.tracked_cwd_valid = 1;
        }
    }
    size_t len = strlen(simdisk_state.tracked_cwd);
    if (len >= out_cap) {
        pthread_mutex_unlock(&simdisk_state.cwd_lock);
        return -1;
    }
    memcpy(out, simdisk_state.tracked_cwd, len + 1);
    pthread_mutex_unlock(&simdisk_state.cwd_lock);
    return 0;
}

static void simdisk_set_cwd(const char *norm_abs) {
    pthread_mutex_lock(&simdisk_state.cwd_lock);
    snprintf(simdisk_state.tracked_cwd, sizeof(simdisk_state.tracked_cwd), "%s", norm_abs);
    simdisk_state.tracked_cwd_valid = 1;
    pthread_mutex_unlock(&simdisk_state.cwd_lock);
}

enum simdiskPathMatch {
    PATH_OUTSIDE = 0,
    PATH_INSIDE = 1,
    PATH_ERROR = -1
};

struct simdiskResolvedPath {
    enum simdiskPathMatch match;
    int err_no;
    int trailing_slash;
    char norm_abs[PATH_MAX];
    char rel_path[PATH_MAX];
};

static void simdisk_resolve_path(int dirfd, const char *path, struct simdiskResolvedPath *res) {
    memset(res, 0, sizeof(*res));
    if (!path) {
        res->match = PATH_ERROR;
        res->err_no = EFAULT;
        return;
    }
    size_t path_len = strlen(path);
    if (path_len == 0) {
        res->match = PATH_ERROR;
        res->err_no = ENOENT;
        return;
    }
    res->trailing_slash = (path[path_len - 1] == '/');

    char combined[PATH_MAX * 2];
    if (path[0] == '/') {
        if (path_len >= sizeof(combined)) {
            res->match = PATH_ERROR;
            res->err_no = ENAMETOOLONG;
            return;
        }
        memcpy(combined, path, path_len + 1);
    } else if (dirfd == AT_FDCWD) {
        char cwd[PATH_MAX];
        if (simdisk_get_cwd(cwd, sizeof(cwd)) != 0) {
            res->match = PATH_OUTSIDE;
            return;
        }
        int n = snprintf(combined, sizeof(combined), "%s/%s", cwd, path);
        if (n < 0 || (size_t)n >= sizeof(combined)) {
            res->match = PATH_ERROR;
            res->err_no = ENAMETOOLONG;
            return;
        }
    } else {
        char base[PATH_MAX];
        int found_tracked = 0;
        int is_dir = 0;
        if (dirfd >= 0 && dirfd < SIMDISK_MAX_TRACKED_FDS) {
            pthread_mutex_lock(&simdisk_state.fd_table_lock);
            struct simdiskFdEntry *e = &simdisk_state.fd_table[dirfd];
            if (e->kind != FD_UNUSED) {
                found_tracked = 1;
                is_dir = e->is_dir;
                if (is_dir) {
                    int bn;
                    if (e->dir_rel_path && e->dir_rel_path[0] != '\0') {
                        bn = snprintf(base, sizeof(base), "%s/%s", simdisk_state.simdisk_dir,
                                      e->dir_rel_path);
                    } else {
                        bn = snprintf(base, sizeof(base), "%s", simdisk_state.simdisk_dir);
                    }
                    if (bn < 0 || (size_t)bn >= sizeof(base)) {
                        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
                        res->match = PATH_ERROR;
                        res->err_no = ENAMETOOLONG;
                        return;
                    }
                }
            }
            pthread_mutex_unlock(&simdisk_state.fd_table_lock);
        }
        if (found_tracked) {
            if (!is_dir) {
                res->match = PATH_ERROR;
                res->err_no = ENOTDIR;
                return;
            }
            int n = snprintf(combined, sizeof(combined), "%s/%s", base, path);
            if (n < 0 || (size_t)n >= sizeof(combined)) {
                res->match = PATH_ERROR;
                res->err_no = ENAMETOOLONG;
                return;
            }
        } else {
            /* Untracked host dirfd: resolve via /proc/self/fd/<dirfd> if possible. */
            char proc_link[64];
            snprintf(proc_link, sizeof(proc_link), "/proc/self/fd/%d", dirfd);
            in_preload++;
            ssize_t rl = readlink(proc_link, base, sizeof(base) - 1);
            in_preload--;
            if (rl <= 0) {
                res->match = PATH_OUTSIDE;
                return;
            }
            base[rl] = '\0';
            int n = snprintf(combined, sizeof(combined), "%s/%s", base, path);
            if (n < 0 || (size_t)n >= sizeof(combined)) {
                res->match = PATH_ERROR;
                res->err_no = ENAMETOOLONG;
                return;
            }
        }
    }

    if (normalize_abs_path(combined, res->norm_abs, sizeof(res->norm_abs)) != 0) {
        res->match = PATH_ERROR;
        res->err_no = ENAMETOOLONG;
        return;
    }

    size_t dlen = simdisk_state.simdisk_dir_len;
    if (dlen > 0 && strncmp(res->norm_abs, simdisk_state.simdisk_dir, dlen) == 0 &&
        (res->norm_abs[dlen] == '\0' || res->norm_abs[dlen] == '/')) {
        res->match = PATH_INSIDE;
        if (res->norm_abs[dlen] == '\0') {
            res->rel_path[0] = '\0';
        } else {
            snprintf(res->rel_path, sizeof(res->rel_path), "%s", res->norm_abs + dlen + 1);
        }
    } else {
        res->match = PATH_OUTSIDE;
    }
}

/* --------------------------------------------------------------------------
 * Internal RPC socket tracking & fork-safe lifecycle
 * -------------------------------------------------------------------------- */

static int is_internal_rpc_fd(int fd) {
    if (fd < 0) return 0;
    if (atomic_load(&simdisk_state.sentinel_fd) == fd) return 1;
    for (int i = 0; i < SIMDISK_MAX_INTERNAL_FDS; i++) {
        if (atomic_load(&simdisk_state.internal_rpc_fds[i]) == fd) return 1;
    }
    return 0;
}

static int register_internal_rpc_fd(int fd) {
    for (int i = 0; i < SIMDISK_MAX_INTERNAL_FDS; i++) {
        int expected = -1;
        if (atomic_compare_exchange_strong(&simdisk_state.internal_rpc_fds[i], &expected, fd)) {
            return i;
        }
    }
    return -1;
}

static void unregister_internal_rpc_fd(int slot_idx, int fd) {
    if (slot_idx >= 0 && slot_idx < SIMDISK_MAX_INTERNAL_FDS) {
        int expected = fd;
        atomic_compare_exchange_strong(&simdisk_state.internal_rpc_fds[slot_idx], &expected, -1);
    }
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EPIPE;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = ECONNRESET;
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int simdisk_connect_socket(void) {
    if (!simdisk_state.server_addr_ready) {
        errno = EIO;
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    for (;;) {
        if (connect(fd, (const struct sockaddr *)&simdisk_state.server_addr,
                    sizeof(simdisk_state.server_addr)) == 0) {
            break;
        }
        if (errno == EINTR) continue;
        int saved = errno;
        simdisk_state.syms.close_f(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int simdisk_send_hello_on_fd(int fd, uint32_t role, uint32_t pid, uint32_t parent_pid, uint64_t req_id) {
    size_t node_len = strlen(simdisk_state.node_id);
    SimdiskReqHdr req;
    memset(&req, 0, sizeof(req));
    req.magic = SIMDISK_WIRE_MAGIC;
    req.version = SIMDISK_WIRE_VERSION;
    req.opcode = SIMDISK_OP_HELLO;
    req.flags = role;
    req.req_id = req_id;
    req.pid = pid;
    req.fd_arg = (int32_t)parent_pid;
    req.offset_arg = (int64_t)simdisk_state.incarnation_id;
    req.payload_len = (uint32_t)node_len;
    req.reserved = 0;

    if (send_all(fd, &req, sizeof(req)) != 0) return -1;
    if (node_len > 0 && send_all(fd, simdisk_state.node_id, node_len) != 0) return -1;

    SimdiskRespHdr resp;
    if (recv_all(fd, &resp, sizeof(resp)) != 0) return -1;
    if (resp.magic != SIMDISK_WIRE_MAGIC || resp.req_id != req_id) {
        errno = EPROTO;
        return -1;
    }
    if (resp.payload_len > 0) {
        uint8_t sink[256];
        uint32_t rem = resp.payload_len;
        while (rem > 0) {
            uint32_t chunk = rem > sizeof(sink) ? (uint32_t)sizeof(sink) : rem;
            if (recv_all(fd, sink, chunk) != 0) return -1;
            rem -= chunk;
        }
    }
    if (resp.err_no != 0) {
        errno = resp.err_no;
        return -1;
    }
    return 0;
}

static void simdisk_tls_conn_destructor(void *val) {
    (void)val;
    if (tls_conn.fd >= 0 && tls_conn.owner_pid == getpid()) {
        int fd = tls_conn.fd;
        int slot = tls_conn.slot_idx;
        tls_conn.fd = -1;
        tls_conn.slot_idx = -1;
        tls_conn.owner_pid = 0;
        unregister_internal_rpc_fd(slot, fd);
        if (simdisk_state.syms.close_f) {
            in_preload++;
            simdisk_state.syms.close_f(fd);
            in_preload--;
        }
    }
}

static void simdisk_atfork_prepare(void) {
    pthread_mutex_lock(&simdisk_state.fd_table_lock);
    pthread_mutex_lock(&simdisk_state.dir_table_lock);
    pthread_mutex_lock(&simdisk_state.cwd_lock);
}

static void simdisk_atfork_parent(void) {
    pthread_mutex_unlock(&simdisk_state.cwd_lock);
    pthread_mutex_unlock(&simdisk_state.dir_table_lock);
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
}

/* Strictly async-signal-safe child handler: raw real_close + atomic stores, zero malloc. */
static void simdisk_atfork_child(void) {
    int sfd = atomic_exchange(&simdisk_state.sentinel_fd, -1);
    if (sfd >= 0 && simdisk_state.syms.close_f) {
        simdisk_state.syms.close_f(sfd);
    }
    for (int i = 0; i < SIMDISK_MAX_INTERNAL_FDS; i++) {
        int rfd = atomic_exchange(&simdisk_state.internal_rpc_fds[i], -1);
        if (rfd >= 0 && simdisk_state.syms.close_f) {
            simdisk_state.syms.close_f(rfd);
        }
    }
    tls_conn.fd = -1;
    tls_conn.slot_idx = -1;
    tls_conn.owner_pid = 0;
    tls_conn.next_req_id = 1;

    pid_t prev = atomic_load(&simdisk_state.current_pid);
    atomic_store(&simdisk_state.parent_pid, prev);
    atomic_store(&simdisk_state.current_pid, getpid());
    atomic_store(&simdisk_state.is_fork_child, 1);

    pthread_mutex_unlock(&simdisk_state.cwd_lock);
    pthread_mutex_unlock(&simdisk_state.dir_table_lock);
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
}

static struct simdiskRpcConn *simdisk_get_conn(void) {
    pid_t me = getpid();
    if (tls_conn.fd >= 0 && tls_conn.owner_pid == me) {
        return &tls_conn;
    }

    /* Handle raw clone() bypassing pthread_atfork. */
    if (tls_conn.fd >= 0 && tls_conn.owner_pid != me) {
        int old_fd = tls_conn.fd;
        int old_slot = tls_conn.slot_idx;
        tls_conn.fd = -1;
        tls_conn.slot_idx = -1;
        tls_conn.owner_pid = 0;
        unregister_internal_rpc_fd(old_slot, old_fd);
        simdisk_state.syms.close_f(old_fd);
    }

    if (atomic_load(&simdisk_state.current_pid) != me) {
        pid_t prev = atomic_exchange(&simdisk_state.current_pid, me);
        if (prev != 0 && prev != me) {
            atomic_store(&simdisk_state.parent_pid, prev);
            atomic_store(&simdisk_state.is_fork_child, 1);
            int sfd = atomic_exchange(&simdisk_state.sentinel_fd, -1);
            if (sfd >= 0) simdisk_state.syms.close_f(sfd);
        }
    }

    if (!atomic_load(&simdisk_state.is_fork_child) &&
        atomic_load(&simdisk_state.sentinel_fd) < 0) {
        int sfd = simdisk_connect_socket();
        if (sfd >= 0) {
            if (simdisk_send_hello_on_fd(sfd, SIMDISK_ROLE_PRIMARY_SENTINEL, (uint32_t)me, 0, 1) ==
                0) {
                int expected = -1;
                if (!atomic_compare_exchange_strong(&simdisk_state.sentinel_fd, &expected, sfd)) {
                    simdisk_state.syms.close_f(sfd);
                }
            } else {
                simdisk_state.syms.close_f(sfd);
            }
        }
    }

    int fd = simdisk_connect_socket();
    if (fd < 0) return NULL;

    uint32_t role = atomic_load(&simdisk_state.is_fork_child)
                        ? SIMDISK_ROLE_FORK_CHILD_RPC_WORKER
                        : SIMDISK_ROLE_RPC_WORKER;
    uint32_t ppid = atomic_load(&simdisk_state.is_fork_child)
                        ? (uint32_t)atomic_load(&simdisk_state.parent_pid)
                        : 0u;
    uint64_t req_id = tls_conn.next_req_id++;

    if (simdisk_send_hello_on_fd(fd, role, (uint32_t)me, ppid, req_id) != 0) {
        int saved = errno;
        simdisk_state.syms.close_f(fd);
        errno = saved;
        return NULL;
    }

    int slot = register_internal_rpc_fd(fd);
    tls_conn.fd = fd;
    tls_conn.slot_idx = slot;
    tls_conn.owner_pid = me;
    if (simdisk_state.tls_key_ready) {
        (void)pthread_setspecific(simdisk_state.tls_conn_key, (void *)(intptr_t)1);
    }
    return &tls_conn;
}

static void simdisk_drop_tls_conn(void) {
    if (tls_conn.fd >= 0) {
        int fd = tls_conn.fd;
        int slot = tls_conn.slot_idx;
        tls_conn.fd = -1;
        tls_conn.slot_idx = -1;
        tls_conn.owner_pid = 0;
        unregister_internal_rpc_fd(slot, fd);
        simdisk_state.syms.close_f(fd);
    }
}

/* Executes one synchronous RPC on the calling thread's dedicated TCP socket.
 * No global lock is held across TCP I/O. */
static int simdisk_rpc(uint16_t opcode,
                       uint32_t flags,
                       int32_t fd_arg,
                       int64_t offset_arg,
                       uint32_t reserved,
                       const void *req_payload,
                       uint32_t req_len,
                       SimdiskRespHdr *resp_out,
                       void *resp_buf,
                       uint32_t resp_buf_cap,
                       uint8_t **resp_alloc_out) {
    in_preload++;
    struct simdiskRpcConn *conn = simdisk_get_conn();
    if (!conn) {
        int saved = errno ? errno : EIO;
        in_preload--;
        errno = saved;
        return -1;
    }

    uint64_t req_id = conn->next_req_id++;
    SimdiskReqHdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = SIMDISK_WIRE_MAGIC;
    hdr.version = SIMDISK_WIRE_VERSION;
    hdr.opcode = opcode;
    hdr.flags = flags;
    hdr.req_id = req_id;
    hdr.pid = (uint32_t)getpid();
    hdr.fd_arg = fd_arg;
    hdr.offset_arg = offset_arg;
    hdr.payload_len = req_len;
    hdr.reserved = reserved;

    if (send_all(conn->fd, &hdr, sizeof(hdr)) != 0 ||
        (req_len > 0 && send_all(conn->fd, req_payload, req_len) != 0)) {
        simdisk_drop_tls_conn();
        in_preload--;
        errno = EIO;
        return -1;
    }

    SimdiskRespHdr resp;
    if (recv_all(conn->fd, &resp, sizeof(resp)) != 0) {
        simdisk_drop_tls_conn();
        in_preload--;
        errno = EIO;
        return -1;
    }

    if (resp.magic != SIMDISK_WIRE_MAGIC || resp.req_id != req_id) {
        simdisk_drop_tls_conn();
        in_preload--;
        errno = EIO;
        return -1;
    }

    if (resp.payload_len > 0) {
        if (resp_alloc_out != NULL) {
            uint8_t *buf = (uint8_t *)malloc(resp.payload_len);
            if (!buf) {
                simdisk_drop_tls_conn();
                in_preload--;
                errno = ENOMEM;
                return -1;
            }
            if (recv_all(conn->fd, buf, resp.payload_len) != 0) {
                free(buf);
                simdisk_drop_tls_conn();
                in_preload--;
                errno = EIO;
                return -1;
            }
            *resp_alloc_out = buf;
        } else if (resp_buf != NULL && resp.payload_len <= resp_buf_cap) {
            if (recv_all(conn->fd, resp_buf, resp.payload_len) != 0) {
                simdisk_drop_tls_conn();
                in_preload--;
                errno = EIO;
                return -1;
            }
        } else {
            /* Drain unexpected/oversized payload to keep framing intact. */
            uint8_t sink[512];
            uint32_t rem = resp.payload_len;
            while (rem > 0) {
                uint32_t chunk = rem > sizeof(sink) ? (uint32_t)sizeof(sink) : rem;
                if (recv_all(conn->fd, sink, chunk) != 0) {
                    simdisk_drop_tls_conn();
                    in_preload--;
                    errno = EIO;
                    return -1;
                }
                rem -= chunk;
            }
        }
    } else if (resp_alloc_out != NULL) {
        *resp_alloc_out = NULL;
    }

    if (resp_out) *resp_out = resp;
    in_preload--;
    if (resp.err_no != 0) {
        errno = resp.err_no;
        return -1;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Configuration & constructor initialization
 * -------------------------------------------------------------------------- */

static int parse_server_addr(const char *spec, struct sockaddr_in *out) {
    char host[256];
    uint16_t port = SIMDISK_DEFAULT_PORT;

    if (!spec || spec[0] == '\0') {
        snprintf(host, sizeof(host), "%s", SIMDISK_DEFAULT_HOST);
    } else {
        const char *colon = strrchr(spec, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - spec);
            if (hlen == 0 || hlen >= sizeof(host)) return -1;
            memcpy(host, spec, hlen);
            host[hlen] = '\0';
            char *endp = NULL;
            unsigned long pval = strtoul(colon + 1, &endp, 10);
            if (!endp || *endp != '\0' || pval == 0 || pval > 65535ul) return -1;
            port = (uint16_t)pval;
        } else {
            if (strlen(spec) >= sizeof(host)) return -1;
            snprintf(host, sizeof(host), "%s", spec);
        }
    }

    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons(port);

    if (strcmp(host, "localhost") == 0) {
        out->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return 0;
    }
    if (inet_pton(AF_INET, host, &out->sin_addr) == 1) {
        return 0;
    }

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) == 0 && res != NULL) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)res->ai_addr;
        out->sin_addr = sin->sin_addr;
        freeaddrinfo(res);
        return 0;
    }
    return -1;
}

static int simdisk_planted_bug_token_match(const char *env_val, const char *name) {
    if (!env_val || !name || name[0] == '\0') return 0;
    size_t nlen = strlen(name);
    const char *p = env_val;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        if ((size_t)(p - start) == nlen && memcmp(start, name, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int simdisk_is_aof_incr_rel_path(const char *rel) {
    if (!rel || rel[0] == '\0') return 0;
    size_t len = strlen(rel);
    if (strstr(rel, ".incr.aof") != NULL) return 1;
    if (len >= 5 && strcmp(rel + len - 5, ".incr") == 0) return 1;
    if (strcmp(rel, "appendonly.aof") == 0) return 1;
    return 0;
}

static int simdisk_is_aof_dir_rel_path(const char *rel) {
    if (!rel || rel[0] == '\0') return 0;
    return strstr(rel, "appendonlydir") != NULL;
}

static int simdisk_is_nodes_conf_rel_path(const char *rel) {
    if (!rel || rel[0] == '\0') return 0;
    const char *base = strrchr(rel, '/');
    base = base ? (base + 1) : rel;
    return strcmp(base, "nodes.conf") == 0 || strncmp(base, "nodes.conf.tmp-", 15) == 0;
}

static void simdisk_init_once_fn(void) {
    simdisk_ensure_syms();
    in_preload++;

    atomic_store(&simdisk_state.sentinel_fd, -1);
    for (int i = 0; i < SIMDISK_MAX_INTERNAL_FDS; i++) {
        atomic_store(&simdisk_state.internal_rpc_fds[i], -1);
    }
    atomic_store(&simdisk_state.scratch_seq, 1);

    const char *env_dir = getenv("SIMDISK_DIR");
    if (!env_dir || env_dir[0] == '\0') {
        simdisk_state.enabled = 0;
        in_preload--;
        return;
    }

    /* Canonicalize SIMDISK_DIR: use realpath if it exists on host, else lexical norm. */
    char resolved_buf[PATH_MAX];
    if (realpath(env_dir, resolved_buf) != NULL &&
        normalize_abs_path(resolved_buf, simdisk_state.simdisk_dir, sizeof(simdisk_state.simdisk_dir)) == 0) {
        /* ok */
    } else if (env_dir[0] == '/') {
        if (normalize_abs_path(env_dir, simdisk_state.simdisk_dir, sizeof(simdisk_state.simdisk_dir)) != 0) {
            simdisk_state.enabled = 0;
            in_preload--;
            return;
        }
    } else {
        char cwd[PATH_MAX];
        char combined[PATH_MAX * 2];
        if (!simdisk_state.syms.getcwd_f || simdisk_state.syms.getcwd_f(cwd, sizeof(cwd)) == NULL) {
            simdisk_state.enabled = 0;
            in_preload--;
            return;
        }
        snprintf(combined, sizeof(combined), "%s/%s", cwd, env_dir);
        if (normalize_abs_path(combined, simdisk_state.simdisk_dir, sizeof(simdisk_state.simdisk_dir)) != 0) {
            simdisk_state.enabled = 0;
            in_preload--;
            return;
        }
    }
    simdisk_state.simdisk_dir_len = strlen(simdisk_state.simdisk_dir);

    const char *env_node = getenv("SIMDISK_NODE_ID");
    snprintf(simdisk_state.node_id, sizeof(simdisk_state.node_id), "%s",
             (env_node && env_node[0] != '\0') ? env_node : "n1");

    const char *env_inc = getenv("SIMDISK_INCARNATION");
    simdisk_state.incarnation_id =
        (env_inc && env_inc[0] != '\0') ? (uint32_t)strtoul(env_inc, NULL, 10) : 1u;

    const char *env_addr = getenv("SIMDISK_ADDR");
    simdisk_state.server_addr_ready =
        (parse_server_addr(env_addr, &simdisk_state.server_addr) == 0);

    const char *env_scratch = getenv("SIMDISK_SCRATCH_DIR");
    snprintf(simdisk_state.scratch_dir, sizeof(simdisk_state.scratch_dir), "%s",
             (env_scratch && env_scratch[0] != '\0') ? env_scratch : "/tmp");
    if (simdisk_state.syms.mkdir_f) {
        (void)simdisk_state.syms.mkdir_f(simdisk_state.scratch_dir, 0700);
    }

    char init_cwd[PATH_MAX];
    if (simdisk_state.syms.getcwd_f && simdisk_state.syms.getcwd_f(init_cwd, sizeof(init_cwd)) != NULL &&
        normalize_abs_path(init_cwd, simdisk_state.tracked_cwd, sizeof(simdisk_state.tracked_cwd)) == 0) {
        simdisk_state.tracked_cwd_valid = 1;
    }

    pid_t me = getpid();
    atomic_store(&simdisk_state.root_pid, me);
    atomic_store(&simdisk_state.current_pid, me);
    atomic_store(&simdisk_state.parent_pid, 0);
    atomic_store(&simdisk_state.is_fork_child, 0);

    if (pthread_key_create(&simdisk_state.tls_conn_key, simdisk_tls_conn_destructor) == 0) {
        simdisk_state.tls_key_ready = 1;
    }
    (void)pthread_atfork(simdisk_atfork_prepare, simdisk_atfork_parent, simdisk_atfork_child);

    const char *bug_env = getenv("VALKEY_DST_PLANTED_BUG");
    simdisk_state.planted_skip_aof_fdatasync = simdisk_planted_bug_token_match(bug_env, "skip_aof_fdatasync");
    simdisk_state.planted_skip_manifest_dir_fsync = simdisk_planted_bug_token_match(bug_env, "skip_manifest_dir_fsync");
    simdisk_state.planted_skip_nodes_conf_fsync = simdisk_planted_bug_token_match(bug_env, "skip_nodes_conf_fsync");

    simdisk_state.enabled = 1;
    in_preload--;

    /* PrimarySentinel is opened lazily on the first simdisk RPC in simdisk_get_conn()
     * so ELF constructor execution never opens a TCP socket before Shadow's injector
     * enables syscall interception. */
}

static inline int simdisk_active(void) {
    if (in_preload > 0) return 0;
    pthread_once(&init_once, simdisk_init_once_fn);
    return simdisk_state.enabled;
}

__attribute__((constructor)) static void simdisk_ctor(void) {
    pthread_once(&init_once, simdisk_init_once_fn);
}

/* --------------------------------------------------------------------------
 * FD table helpers
 * -------------------------------------------------------------------------- */

static int fd_table_get_copy(int fd, struct simdiskFdEntry *out) {
    if (fd < 0 || fd >= SIMDISK_MAX_TRACKED_FDS) return 0;
    pthread_mutex_lock(&simdisk_state.fd_table_lock);
    struct simdiskFdEntry *e = &simdisk_state.fd_table[fd];
    int active = (e->kind != FD_UNUSED);
    if (active && out) {
        *out = *e;
        out->dir_rel_path = NULL;
    }
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    return active;
}

static void fd_table_set(int fd, const struct simdiskFdEntry *entry, const char *dir_rel_path) {
    if (fd < 0 || fd >= SIMDISK_MAX_TRACKED_FDS) return;
    char *dup_path = NULL;
    if (entry->is_dir && dir_rel_path != NULL) {
        dup_path = strdup(dir_rel_path);
    }
    pthread_mutex_lock(&simdisk_state.fd_table_lock);
    struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
    char *old_path = slot->dir_rel_path;
    *slot = *entry;
    slot->dir_rel_path = dup_path;
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    free(old_path);
}

static void fd_table_clear(int fd) {
    if (fd < 0 || fd >= SIMDISK_MAX_TRACKED_FDS) return;
    pthread_mutex_lock(&simdisk_state.fd_table_lock);
    struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
    char *old_path = slot->dir_rel_path;
    memset(slot, 0, sizeof(*slot));
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    free(old_path);
}

/* --------------------------------------------------------------------------
 * Flag and stat conversion helpers
 * -------------------------------------------------------------------------- */

static uint32_t host_open_flags_to_wire(int flags) {
    uint32_t wf = 0;
    int acc = flags & O_ACCMODE;
    if (acc == O_WRONLY)
        wf |= SIMDISK_O_WRONLY;
    else if (acc == O_RDWR)
        wf |= SIMDISK_O_RDWR;
    else
        wf |= SIMDISK_O_RDONLY;

    if (flags & O_CREAT) wf |= SIMDISK_O_CREAT;
    if (flags & O_EXCL) wf |= SIMDISK_O_EXCL;
    if (flags & O_TRUNC) wf |= SIMDISK_O_TRUNC;
    if (flags & O_APPEND) wf |= SIMDISK_O_APPEND;
#ifdef O_DIRECTORY
    if (flags & O_DIRECTORY) wf |= SIMDISK_O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    if (flags & O_NOFOLLOW) wf |= SIMDISK_O_NOFOLLOW;
#endif
    return wf;
}

static int host_whence_to_wire(int whence, uint32_t *out) {
    if (whence == SEEK_SET) {
        *out = SIMDISK_SEEK_SET;
        return 0;
    }
    if (whence == SEEK_CUR) {
        *out = SIMDISK_SEEK_CUR;
        return 0;
    }
    if (whence == SEEK_END) {
        *out = SIMDISK_SEEK_END;
        return 0;
    }
    return -1;
}

static void fill_stat_from_wire(struct stat *st, const SimdiskWireStat *ws) {
    memset(st, 0, sizeof(*st));
    st->st_dev = SIMDISK_SYNTH_DEV;
    st->st_ino = (ino_t)ws->ino;
    st->st_mode = (mode_t)ws->mode;
    st->st_nlink = (nlink_t)ws->nlink;
    st->st_uid = getuid();
    st->st_gid = getgid();
    st->st_size = (off_t)ws->size;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt_t)((ws->size + 511u) / 512u);
}

static void fill_stat64_from_wire(struct stat64 *st, const SimdiskWireStat *ws) {
    memset(st, 0, sizeof(*st));
    st->st_dev = SIMDISK_SYNTH_DEV;
    st->st_ino = (ino64_t)ws->ino;
    st->st_mode = (mode_t)ws->mode;
    st->st_nlink = (nlink_t)ws->nlink;
    st->st_uid = getuid();
    st->st_gid = getgid();
    st->st_size = (off64_t)ws->size;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt64_t)((ws->size + 511u) / 512u);
}

/* --------------------------------------------------------------------------
 * Chunked PREAD / PWRITE helpers
 * -------------------------------------------------------------------------- */

static ssize_t simdisk_write_all_mode(int fd,
                                      const uint8_t *buf,
                                      size_t len,
                                      uint64_t offset,
                                      int use_append_seq,
                                      size_t *written_out) {
    size_t done = 0;
    uint32_t io_flags = use_append_seq ? SIMDISK_IO_SEQUENTIAL : SIMDISK_IO_AT_OFFSET;
    while (done < len) {
        uint32_t chunk = (len - done) > SIMDISK_MAX_CHUNK_BYTES
                             ? SIMDISK_MAX_CHUNK_BYTES
                             : (uint32_t)(len - done);
        SimdiskRespHdr resp;
        int64_t off_arg = use_append_seq ? 0 : (int64_t)(offset + done);
        if (simdisk_rpc(SIMDISK_OP_WRITE, io_flags, fd, off_arg, 0, buf + done, chunk, &resp, NULL,
                        0, NULL) != 0) {
            if (written_out) *written_out = done;
            return -1;
        }
        if (resp.ret_val <= 0) {
            if (written_out) *written_out = done;
            errno = EIO;
            return -1;
        }
        done += (size_t)resp.ret_val;
    }
    if (written_out) *written_out = done;
    return (ssize_t)done;
}

static int simdisk_populate_scratch_from_remote(int fd, uint64_t *size_out) {
    uint8_t *buf = (uint8_t *)malloc(65536);
    if (!buf) {
        errno = ENOMEM;
        return -1;
    }
    uint64_t off = 0;
    for (;;) {
        SimdiskRespHdr resp;
        if (simdisk_rpc(SIMDISK_OP_PREAD, SIMDISK_IO_AT_OFFSET, fd, (int64_t)off, 65536, NULL, 0,
                        &resp, buf, 65536, NULL) != 0) {
            int saved = errno;
            free(buf);
            errno = saved;
            return -1;
        }
        if (resp.ret_val <= 0) break;
        size_t n = (size_t)resp.ret_val;
        size_t written = 0;
        in_preload++;
        while (written < n) {
            ssize_t w = simdisk_state.syms.pwrite_f(fd, buf + written, n - written,
                                                    (off_t)(off + written));
            if (w < 0) {
                if (errno == EINTR) continue;
                int saved = errno;
                in_preload--;
                free(buf);
                errno = saved;
                return -1;
            }
            written += (size_t)w;
        }
        in_preload--;
        off += n;
        if (n < 65536) break;
    }
    free(buf);
    if (size_out) *size_out = off;
    return 0;
}

static int create_unlinked_scratch_fd(int cloexec) {
    char path[PATH_MAX];
    int flags = O_RDWR | O_CREAT | O_EXCL | (cloexec ? O_CLOEXEC : 0);
    for (int attempt = 0; attempt < 64; attempt++) {
        uint64_t seq = atomic_fetch_add(&simdisk_state.scratch_seq, 1);
        int pn = snprintf(path, sizeof(path), "%s/simdisk_stdio_%d_%llu.tmp",
                          simdisk_state.scratch_dir, (int)getpid(), (unsigned long long)seq);
        if (pn < 0 || (size_t)pn >= sizeof(path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        in_preload++;
        int fd = simdisk_state.syms.open_f(path, flags, 0600);
        if (fd >= 0) {
            (void)simdisk_state.syms.unlink_f(path);
            in_preload--;
            return fd;
        }
        int err = errno;
        in_preload--;
        if (err != EEXIST) {
            errno = err;
            return -1;
        }
    }
    errno = EEXIST;
    return -1;
}

/* Streams dirty delta range from scratch_fd to simdisk_server via PWRITE.
 * When call_fflush is non-zero, flushes glibc's stdio buffer first. */
static int simdisk_stdio_sync(int fd, FILE *fp, int call_fflush) {
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e) || e.kind != FD_STDIO_BACKED) {
        return 0;
    }
    if (fp && e.fp && e.fp != fp) {
        return 0;
    }
    if (!fp) fp = e.fp;

    if (call_fflush && fp) {
        in_preload++;
        int r = simdisk_state.syms.fflush_f(fp);
        int saved = errno;
        in_preload--;
        if (r != 0) {
            errno = saved;
            return -1;
        }
    }

    if (!e.writable) return 0;

    /* Re-read entry metadata after fflush. */
    if (!fd_table_get_copy(fd, &e) || e.kind != FD_STDIO_BACKED) {
        return 0;
    }
    if (e.last_was_read && !call_fflush) {
        return 0;
    }

    struct stat kst;
    in_preload++;
    int sr = simdisk_state.syms.fstat_f(fd, &kst);
    off_t cur_pos = (call_fflush && fp) ? simdisk_state.syms.ftello_f(fp)
                                        : simdisk_state.syms.lseek_f(fd, 0, SEEK_CUR);
    in_preload--;
    if (sr != 0 || cur_pos < 0) return 0;

    uint64_t host_size = (uint64_t)kst.st_size;
    uint64_t start_off = 0;
    uint64_t end_off = 0;

    if (e.append) {
        start_off = e.remote_size;
        end_off = host_size;
    } else if (e.last_was_read) {
        /* Nothing written since last fread; clear flag if fflush transitions out of read mode. */
        if (call_fflush) {
            pthread_mutex_lock(&simdisk_state.fd_table_lock);
            struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
            if (slot->kind == FD_STDIO_BACKED) {
                slot->synced_off = (uint64_t)cur_pos;
                slot->last_was_read = 0;
            }
            pthread_mutex_unlock(&simdisk_state.fd_table_lock);
        }
        return 0;
    } else {
        start_off = e.synced_off;
        end_off = (uint64_t)cur_pos;
        if (host_size > e.remote_size && host_size > end_off) {
            end_off = host_size;
        }
    }

    if (end_off <= start_off) {
        if (call_fflush) {
            pthread_mutex_lock(&simdisk_state.fd_table_lock);
            struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
            if (slot->kind == FD_STDIO_BACKED) {
                slot->last_was_read = 0;
            }
            pthread_mutex_unlock(&simdisk_state.fd_table_lock);
        }
        return 0;
    }

    size_t total = (size_t)(end_off - start_off);
    size_t buf_sz = total > SIMDISK_MAX_CHUNK_BYTES ? SIMDISK_MAX_CHUNK_BYTES : total;
    uint8_t *buf = (uint8_t *)malloc(buf_sz);
    if (!buf) {
        errno = ENOMEM;
        return -1;
    }

    int use_seq =
        e.append || (!e.is_dir && e.remote_off != SIMDISK_REMOTE_OFF_UNKNOWN &&
                     start_off == e.remote_off);
    uint64_t off = start_off;
    while (off < end_off) {
        size_t want = (size_t)(end_off - off);
        if (want > buf_sz) want = buf_sz;

        size_t got = 0;
        in_preload++;
        while (got < want) {
            ssize_t r = simdisk_state.syms.pread_f(fd, buf + got, want - got, (off_t)(off + got));
            if (r < 0) {
                if (errno == EINTR) continue;
                int saved = errno;
                in_preload--;
                free(buf);
                errno = saved;
                return -1;
            }
            if (r == 0) break;
            got += (size_t)r;
        }
        in_preload--;

        if (got == 0) break;
        size_t chunk_written = 0;
        if (simdisk_write_all_mode(fd, buf, got, off, use_seq, &chunk_written) < 0) {
            int saved = errno;
            off += chunk_written;
            uint64_t final_remote_size = e.remote_size;
            pthread_mutex_lock(&simdisk_state.fd_table_lock);
            struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
            if (slot->kind == FD_STDIO_BACKED) {
                if (off > start_off) {
                    slot->synced_off = off;
                    if (off > slot->remote_size) slot->remote_size = off;
                    if (use_seq) slot->remote_off = off;
                }
                final_remote_size = slot->remote_size;
            }
            pthread_mutex_unlock(&simdisk_state.fd_table_lock);
            if (call_fflush && fp) {
                /* Rewind local scratch stream and file length back to the last offset accepted
                 * by simdisk_server so failed bytes are not silently re-sent if the caller
                 * ignores the write error and continues writing (e.g. Valkey PR #5782). */
                in_preload++;
                (void)simdisk_state.syms.fseeko_f(fp, (off_t)off, SEEK_SET);
                if (host_size > final_remote_size) {
                    (void)simdisk_state.syms.ftruncate_f(fd, (off_t)final_remote_size);
                }
                in_preload--;
            }
            free(buf);
            errno = saved;
            return -1;
        }
        off += got;
    }
    free(buf);

    pthread_mutex_lock(&simdisk_state.fd_table_lock);
    struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
    if (slot->kind == FD_STDIO_BACKED) {
        slot->synced_off = (uint64_t)cur_pos;
        if (off > slot->remote_size) slot->remote_size = off;
        if (use_seq) slot->remote_off = off;
        if (call_fflush) slot->last_was_read = 0;
    }
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    return 0;
}

/* --------------------------------------------------------------------------
 * Core open / stat / rename / unlink / mkdir / rmdir / access helpers
 * -------------------------------------------------------------------------- */

static int simdisk_open_common(int dirfd, const char *path, int flags, mode_t mode) {
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(dirfd, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        int fd = (dirfd == AT_FDCWD) ? simdisk_state.syms.open_f(path, flags, mode)
                                     : simdisk_state.syms.openat_f(dirfd, path, flags, mode);
        int saved = errno;
        in_preload--;
        errno = saved;
        return fd;
    }

    uint32_t wf = host_open_flags_to_wire(flags);
    if (rp.trailing_slash && rp.rel_path[0] != '\0') {
        if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) {
            /* Check if existing regular file -> ENOTDIR, else EISDIR. */
            SimdiskWireStat ws;
            SimdiskRespHdr sresp;
            if (simdisk_rpc(SIMDISK_OP_STAT, 0, -1, 0, 0, rp.rel_path,
                            (uint32_t)strlen(rp.rel_path), &sresp, &ws, sizeof(ws), NULL) == 0 &&
                !S_ISDIR(ws.mode)) {
                errno = ENOTDIR;
            } else {
                errno = EISDIR;
            }
            return -1;
        }
        wf |= SIMDISK_O_DIRECTORY;
    }

    int cloexec = (flags & O_CLOEXEC) != 0;
    in_preload++;
    int local_fd = simdisk_state.syms.open_f("/dev/null", O_RDONLY | (cloexec ? O_CLOEXEC : 0));
    int open_err = errno;
    in_preload--;
    if (local_fd < 0) {
        errno = open_err;
        return -1;
    }
    if (local_fd >= SIMDISK_MAX_TRACKED_FDS) {
        in_preload++;
        simdisk_state.syms.close_f(local_fd);
        in_preload--;
        errno = EMFILE;
        return -1;
    }

    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_OPEN, wf, local_fd, 0, (uint32_t)(mode & 07777u), rp.rel_path,
                    (uint32_t)strlen(rp.rel_path), &resp, NULL, 0, NULL) != 0) {
        int saved = errno;
        in_preload++;
        simdisk_state.syms.close_f(local_fd);
        in_preload--;
        errno = saved;
        return -1;
    }

    struct simdiskFdEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.kind = FD_RAW;
    entry.ofd_id = (uint64_t)resp.ret_val;
    entry.ino = resp.inode;
    entry.is_dir = (resp.reserved & SIMDISK_RESP_FLAG_IS_DIR) != 0;
    entry.is_aof_incr = (!entry.is_dir && simdisk_is_aof_incr_rel_path(rp.rel_path));
    entry.is_aof_dir = (entry.is_dir && simdisk_is_aof_dir_rel_path(rp.rel_path));
    entry.is_nodes_conf = (!entry.is_dir && simdisk_is_nodes_conf_rel_path(rp.rel_path));
    int acc = flags & O_ACCMODE;
    entry.writable = (acc == O_WRONLY || acc == O_RDWR);
    entry.append = (flags & O_APPEND) != 0;
    fd_table_set(local_fd, &entry, entry.is_dir ? rp.rel_path : NULL);
    return local_fd;
}

static int simdisk_stat_path_wire(int dirfd, const char *path, SimdiskWireStat *ws_out) {
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(dirfd, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        return 1; /* Caller should pass through to real syscall. */
    }

    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_STAT, 0, -1, 0, 0, rp.rel_path, (uint32_t)strlen(rp.rel_path),
                    &resp, ws_out, sizeof(*ws_out), NULL) != 0) {
        return -1;
    }
    if (resp.payload_len < sizeof(*ws_out)) {
        errno = EIO;
        return -1;
    }
    if (rp.trailing_slash && !S_ISDIR(ws_out->mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

static int simdisk_fstat_fd_wire(int fd, SimdiskWireStat *ws_out) {
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return 1; /* Pass through. */
    }
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) {
            return -1;
        }
    }
    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_FSTAT, 0, fd, 0, 0, NULL, 0, &resp, ws_out, sizeof(*ws_out),
                    NULL) != 0) {
        return -1;
    }
    if (resp.payload_len < sizeof(*ws_out)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int simdisk_rename_common(int olddirfd,
                                 const char *oldpath,
                                 int newdirfd,
                                 const char *newpath,
                                 unsigned int flags) {
    uint32_t wflags = SIMDISK_RENAME_NORMAL;
    if (flags & RENAME_NOREPLACE) wflags |= SIMDISK_RENAME_NOREPLACE;
    if (flags & RENAME_EXCHANGE) wflags |= SIMDISK_RENAME_EXCHANGE;
    if (flags & ~(unsigned int)(RENAME_NOREPLACE | RENAME_EXCHANGE)) {
        errno = EINVAL;
        return -1;
    }

    struct simdiskResolvedPath old_rp;
    struct simdiskResolvedPath new_rp;
    simdisk_resolve_path(olddirfd, oldpath, &old_rp);
    if (old_rp.match == PATH_ERROR) {
        errno = old_rp.err_no;
        return -1;
    }
    simdisk_resolve_path(newdirfd, newpath, &new_rp);
    if (new_rp.match == PATH_ERROR) {
        errno = new_rp.err_no;
        return -1;
    }

    if (old_rp.match == PATH_OUTSIDE && new_rp.match == PATH_OUTSIDE) {
        in_preload++;
        int r;
        if (flags != 0 && simdisk_state.syms.renameat2_f) {
            r = simdisk_state.syms.renameat2_f(olddirfd, oldpath, newdirfd, newpath, flags);
        } else if (olddirfd == AT_FDCWD && newdirfd == AT_FDCWD) {
            r = simdisk_state.syms.rename_f(oldpath, newpath);
        } else {
            r = simdisk_state.syms.renameat_f(olddirfd, oldpath, newdirfd, newpath);
        }
        int saved = errno;
        in_preload--;
        errno = saved;
        return r;
    }

    if (old_rp.match != new_rp.match) {
        errno = EXDEV;
        return -1;
    }

    uint32_t old_len = (uint32_t)strlen(old_rp.rel_path);
    uint32_t new_len = (uint32_t)strlen(new_rp.rel_path);
    uint32_t total = 4u + old_len + 4u + new_len;
    uint8_t *payload = (uint8_t *)malloc(total);
    if (!payload) {
        errno = ENOMEM;
        return -1;
    }
    memcpy(payload, &old_len, 4);
    memcpy(payload + 4, old_rp.rel_path, old_len);
    memcpy(payload + 4 + old_len, &new_len, 4);
    memcpy(payload + 8 + old_len, new_rp.rel_path, new_len);

    SimdiskRespHdr resp;
    int rc = simdisk_rpc(SIMDISK_OP_RENAME, wflags, -1, 0, 0, payload, total, &resp, NULL, 0, NULL);
    int saved = errno;
    free(payload);
    errno = saved;
    return rc;
}

static int simdisk_unlink_common(int dirfd, const char *path, int flags) {
    if (flags & ~AT_REMOVEDIR) {
        errno = EINVAL;
        return -1;
    }
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(dirfd, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        int r;
        if (dirfd == AT_FDCWD && flags == 0) {
            r = simdisk_state.syms.unlink_f(path);
        } else {
            r = simdisk_state.syms.unlinkat_f(dirfd, path, flags);
        }
        int saved = errno;
        in_preload--;
        errno = saved;
        return r;
    }

    if (!(flags & AT_REMOVEDIR) && rp.trailing_slash) {
        SimdiskWireStat ws;
        SimdiskRespHdr sresp;
        if (simdisk_rpc(SIMDISK_OP_STAT, 0, -1, 0, 0, rp.rel_path, (uint32_t)strlen(rp.rel_path),
                        &sresp, &ws, sizeof(ws), NULL) != 0) {
            return -1;
        }
        errno = S_ISDIR(ws.mode) ? EISDIR : ENOTDIR;
        return -1;
    }

    uint16_t op = (flags & AT_REMOVEDIR) ? SIMDISK_OP_RMDIR : SIMDISK_OP_UNLINK;
    SimdiskRespHdr resp;
    return simdisk_rpc(op, 0, -1, 0, 0, rp.rel_path, (uint32_t)strlen(rp.rel_path), &resp, NULL, 0,
                       NULL);
}

static int simdisk_mkdir_common(int dirfd, const char *path, mode_t mode) {
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(dirfd, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        int r = (dirfd == AT_FDCWD) ? simdisk_state.syms.mkdir_f(path, mode)
                                    : simdisk_state.syms.mkdirat_f(dirfd, path, mode);
        int saved = errno;
        in_preload--;
        errno = saved;
        return r;
    }

    SimdiskRespHdr resp;
    return simdisk_rpc(SIMDISK_OP_MKDIR, 0, -1, 0, (uint32_t)(mode & 07777u), rp.rel_path,
                       (uint32_t)strlen(rp.rel_path), &resp, NULL, 0, NULL);
}

/* --------------------------------------------------------------------------
 * Interposed raw FD functions
 * -------------------------------------------------------------------------- */

int open(const char *path, int flags, ...) {
    simdisk_ensure_syms();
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
    if (!simdisk_active()) {
        return simdisk_state.syms.open_f(path, flags, mode);
    }
    return simdisk_open_common(AT_FDCWD, path, flags, mode);
}

int open64(const char *path, int flags, ...) {
    simdisk_ensure_syms();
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
    if (!simdisk_active()) {
        open_fn fn = simdisk_state.syms.open64_f ? simdisk_state.syms.open64_f
                                                 : simdisk_state.syms.open_f;
        return fn(path, flags, mode);
    }
    return simdisk_open_common(AT_FDCWD, path, flags, mode);
}

int __open_2(const char *path, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.open_2_f) return simdisk_state.syms.open_2_f(path, flags);
        return simdisk_state.syms.open_f(path, flags);
    }
    return simdisk_open_common(AT_FDCWD, path, flags, 0);
}

int __open64_2(const char *path, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.open64_2_f) return simdisk_state.syms.open64_2_f(path, flags);
        return simdisk_state.syms.open_f(path, flags);
    }
    return simdisk_open_common(AT_FDCWD, path, flags, 0);
}

int openat(int dirfd, const char *path, int flags, ...) {
    simdisk_ensure_syms();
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
    if (!simdisk_active()) {
        return simdisk_state.syms.openat_f(dirfd, path, flags, mode);
    }
    return simdisk_open_common(dirfd, path, flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    simdisk_ensure_syms();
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
    if (!simdisk_active()) {
        openat_fn fn = simdisk_state.syms.openat64_f ? simdisk_state.syms.openat64_f
                                                     : simdisk_state.syms.openat_f;
        return fn(dirfd, path, flags, mode);
    }
    return simdisk_open_common(dirfd, path, flags, mode);
}

int __openat_2(int dirfd, const char *path, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.openat_2_f) return simdisk_state.syms.openat_2_f(dirfd, path, flags);
        return simdisk_state.syms.openat_f(dirfd, path, flags);
    }
    return simdisk_open_common(dirfd, path, flags, 0);
}

int __openat64_2(int dirfd, const char *path, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.openat64_2_f) {
            return simdisk_state.syms.openat64_2_f(dirfd, path, flags);
        }
        return simdisk_state.syms.openat_f(dirfd, path, flags);
    }
    return simdisk_open_common(dirfd, path, flags, 0);
}

int creat(const char *path, mode_t mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.creat_f(path, mode);
    }
    return simdisk_open_common(AT_FDCWD, path, O_CREAT | O_WRONLY | O_TRUNC, mode);
}

int creat64(const char *path, mode_t mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        creat_fn fn = simdisk_state.syms.creat64_f ? simdisk_state.syms.creat64_f
                                                   : simdisk_state.syms.creat_f;
        return fn(path, mode);
    }
    return simdisk_open_common(AT_FDCWD, path, O_CREAT | O_WRONLY | O_TRUNC, mode);
}

int close(int fd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.close_f(fd);
    }
    if (is_internal_rpc_fd(fd)) {
        errno = EBADF;
        return -1;
    }
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.close_f(fd);
    }
    if (e.kind == FD_STDIO_BACKED) {
        (void)simdisk_stdio_sync(fd, e.fp, 0);
    }
    SimdiskRespHdr resp;
    int rpc_rc = simdisk_rpc(SIMDISK_OP_CLOSE, 0, fd, 0, 0, NULL, 0, &resp, NULL, 0, NULL);
    int rpc_err = errno;
    fd_table_clear(fd);

    in_preload++;
    int close_rc = simdisk_state.syms.close_f(fd);
    int close_err = errno;
    in_preload--;

    if (rpc_rc != 0) {
        errno = rpc_err;
        return -1;
    }
    if (close_rc != 0) {
        errno = close_err;
        return -1;
    }
    return 0;
}

int dup(int oldfd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.dup_f(oldfd);
    }
    if (is_internal_rpc_fd(oldfd)) {
        errno = EBADF;
        return -1;
    }
    struct simdiskFdEntry e;
    char dir_path[PATH_MAX];
    int has_dir_path = 0;
    if (oldfd >= 0 && oldfd < SIMDISK_MAX_TRACKED_FDS) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *slot = &simdisk_state.fd_table[oldfd];
        if (slot->kind != FD_UNUSED) {
            e = *slot;
            e.dir_rel_path = NULL;
            if (slot->is_dir && slot->dir_rel_path) {
                snprintf(dir_path, sizeof(dir_path), "%s", slot->dir_rel_path);
                has_dir_path = 1;
            }
        } else {
            e.kind = FD_UNUSED;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    } else {
        e.kind = FD_UNUSED;
    }

    if (e.kind == FD_UNUSED) {
        return simdisk_state.syms.dup_f(oldfd);
    }

    in_preload++;
    int newfd = simdisk_state.syms.dup_f(oldfd);
    int dup_err = errno;
    in_preload--;
    if (newfd < 0) {
        errno = dup_err;
        return -1;
    }
    if (newfd >= SIMDISK_MAX_TRACKED_FDS) {
        in_preload++;
        simdisk_state.syms.close_f(newfd);
        in_preload--;
        errno = EMFILE;
        return -1;
    }

    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_DUP, 0, oldfd, (int64_t)newfd, 0, NULL, 0, &resp, NULL, 0, NULL) !=
        0) {
        int saved = errno;
        in_preload++;
        simdisk_state.syms.close_f(newfd);
        in_preload--;
        errno = saved;
        return -1;
    }

    struct simdiskFdEntry ne = e;
    ne.kind = FD_RAW;
    ne.fp = NULL;
    ne.ofd_id = (uint64_t)resp.ret_val;
    ne.ino = resp.inode;
    fd_table_set(newfd, &ne, has_dir_path ? dir_path : NULL);
    return newfd;
}

static int simdisk_dup2_or_3(int oldfd, int newfd, int flags, int is_dup3) {
    if (is_dup3) {
        if (oldfd == newfd || (flags & ~O_CLOEXEC) != 0) {
            errno = EINVAL;
            return -1;
        }
    }
    if (oldfd < 0 || newfd < 0 || is_internal_rpc_fd(oldfd) || is_internal_rpc_fd(newfd)) {
        errno = EBADF;
        return -1;
    }
    if (newfd >= SIMDISK_MAX_TRACKED_FDS) {
        errno = EBADF;
        return -1;
    }

    struct simdiskFdEntry old_e;
    char dir_path[PATH_MAX];
    int has_dir_path = 0;
    pthread_mutex_lock(&simdisk_state.fd_table_lock);
    if (oldfd < SIMDISK_MAX_TRACKED_FDS && simdisk_state.fd_table[oldfd].kind != FD_UNUSED) {
        old_e = simdisk_state.fd_table[oldfd];
        old_e.dir_rel_path = NULL;
        if (old_e.is_dir && simdisk_state.fd_table[oldfd].dir_rel_path) {
            snprintf(dir_path, sizeof(dir_path), "%s", simdisk_state.fd_table[oldfd].dir_rel_path);
            has_dir_path = 1;
        }
    } else {
        old_e.kind = FD_UNUSED;
    }
    int new_tracked = (simdisk_state.fd_table[newfd].kind != FD_UNUSED);
    pthread_mutex_unlock(&simdisk_state.fd_table_lock);

    if (oldfd == newfd) {
        if (old_e.kind != FD_UNUSED) return newfd;
        return simdisk_state.syms.dup2_f(oldfd, newfd);
    }

    if (old_e.kind == FD_UNUSED && !new_tracked) {
        return is_dup3 ? simdisk_state.syms.dup3_f(oldfd, newfd, flags)
                       : simdisk_state.syms.dup2_f(oldfd, newfd);
    }

    if (old_e.kind == FD_UNUSED && new_tracked) {
        /* Validate oldfd is valid before closing tracked newfd. */
        if (fcntl(oldfd, F_GETFD) == -1) {
            errno = EBADF;
            return -1;
        }
        SimdiskRespHdr resp;
        (void)simdisk_rpc(SIMDISK_OP_CLOSE, 0, newfd, 0, 0, NULL, 0, &resp, NULL, 0, NULL);
        fd_table_clear(newfd);
        in_preload++;
        int r = is_dup3 ? simdisk_state.syms.dup3_f(oldfd, newfd, flags)
                        : simdisk_state.syms.dup2_f(oldfd, newfd);
        int saved = errno;
        in_preload--;
        errno = saved;
        return r;
    }

    /* oldfd is tracked. Replace host placeholder fd at newfd first. */
    in_preload++;
    int r = is_dup3 ? simdisk_state.syms.dup3_f(oldfd, newfd, flags)
                    : simdisk_state.syms.dup2_f(oldfd, newfd);
    int dup_err = errno;
    in_preload--;
    if (r < 0) {
        errno = dup_err;
        return -1;
    }

    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_DUP, 0, oldfd, (int64_t)newfd, 0, NULL, 0, &resp, NULL, 0, NULL) !=
        0) {
        return -1;
    }

    struct simdiskFdEntry ne = old_e;
    ne.kind = FD_RAW;
    ne.fp = NULL;
    ne.ofd_id = (uint64_t)resp.ret_val;
    ne.ino = resp.inode;
    fd_table_set(newfd, &ne, has_dir_path ? dir_path : NULL);
    return newfd;
}

int dup2(int oldfd, int newfd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.dup2_f(oldfd, newfd);
    }
    return simdisk_dup2_or_3(oldfd, newfd, 0, 0);
}

int dup3(int oldfd, int newfd, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.dup3_f(oldfd, newfd, flags);
    }
    return simdisk_dup2_or_3(oldfd, newfd, flags, 1);
}

static ssize_t simdisk_read_common(int fd, void *buf, size_t count, int positional, off64_t offset) {
    if (positional && offset < 0) {
        errno = EINVAL;
        return -1;
    }
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        if (!positional) return simdisk_state.syms.read_f(fd, buf, count);
        return simdisk_state.syms.pread64_f ? simdisk_state.syms.pread64_f(fd, buf, count, offset)
                                            : simdisk_state.syms.pread_f(fd, buf, count, (off_t)offset);
    }
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) return -1;
        if (!positional) {
            pthread_mutex_lock(&simdisk_state.fd_table_lock);
            if (simdisk_state.fd_table[fd].kind == FD_STDIO_BACKED) {
                simdisk_state.fd_table[fd].remote_off = SIMDISK_REMOTE_OFF_UNKNOWN;
            }
            pthread_mutex_unlock(&simdisk_state.fd_table_lock);
        }
    }

    uint32_t io_flags = positional ? SIMDISK_IO_AT_OFFSET : SIMDISK_IO_SEQUENTIAL;
    if (count == 0) {
        SimdiskRespHdr resp;
        if (simdisk_rpc(SIMDISK_OP_PREAD, io_flags, fd, (int64_t)offset, 0, NULL, 0, &resp, NULL, 0,
                        NULL) != 0) {
            return -1;
        }
        return 0;
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;
    while (total < count) {
        uint32_t chunk = (count - total) > SIMDISK_MAX_CHUNK_BYTES
                             ? SIMDISK_MAX_CHUNK_BYTES
                             : (uint32_t)(count - total);
        SimdiskRespHdr resp;
        int64_t off_arg = positional ? (int64_t)(offset + (off64_t)total) : 0;
        if (simdisk_rpc(SIMDISK_OP_PREAD, io_flags, fd, off_arg, chunk, NULL, 0, &resp,
                        dst + total, chunk, NULL) != 0) {
            if (total > 0) return (ssize_t)total;
            return -1;
        }
        if (resp.ret_val <= 0) break;
        total += (size_t)resp.ret_val;
        if ((uint32_t)resp.ret_val < chunk) break;
    }
    return (ssize_t)total;
}

ssize_t read(int fd, void *buf, size_t count) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.read_f(fd, buf, count);
    return simdisk_read_common(fd, buf, count, 0, 0);
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.pread_f(fd, buf, count, offset);
    return simdisk_read_common(fd, buf, count, 1, (off64_t)offset);
}

ssize_t pread64(int fd, void *buf, size_t count, off64_t offset) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.pread64_f
                   ? simdisk_state.syms.pread64_f(fd, buf, count, offset)
                   : simdisk_state.syms.pread_f(fd, buf, count, (off_t)offset);
    }
    return simdisk_read_common(fd, buf, count, 1, offset);
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.readv_f(fd, iov, iovcnt);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.readv_f(fd, iov, iovcnt);
    }
    if (iovcnt < 0 || iovcnt > IOV_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (iovcnt == 0) return 0;

    size_t total_want = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len > (size_t)SSIZE_MAX - total_want) {
            errno = EINVAL;
            return -1;
        }
        total_want += iov[i].iov_len;
    }
    if (total_want == 0) {
        return simdisk_read_common(fd, NULL, 0, 0, 0);
    }

    uint8_t stack_buf[SIMDISK_STACK_IO_BUF];
    uint8_t *tmp = total_want <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(total_want);
    if (!tmp) {
        errno = ENOMEM;
        return -1;
    }

    ssize_t got = simdisk_read_common(fd, tmp, total_want, 0, 0);
    if (got > 0) {
        size_t rem = (size_t)got;
        size_t off = 0;
        for (int i = 0; i < iovcnt && rem > 0; i++) {
            size_t take = iov[i].iov_len < rem ? iov[i].iov_len : rem;
            if (take > 0) {
                memcpy(iov[i].iov_base, tmp + off, take);
                off += take;
                rem -= take;
            }
        }
    }
    if (tmp != stack_buf) free(tmp);
    return got;
}

static ssize_t simdisk_write_common(int fd,
                                    const void *buf,
                                    size_t count,
                                    int positional,
                                    off64_t offset) {
    if (positional && offset < 0) {
        errno = EINVAL;
        return -1;
    }
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        if (!positional) return simdisk_state.syms.write_f(fd, buf, count);
        return simdisk_state.syms.pwrite64_f
                   ? simdisk_state.syms.pwrite64_f(fd, buf, count, offset)
                   : simdisk_state.syms.pwrite_f(fd, buf, count, (off_t)offset);
    }
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) return -1;
        if (!positional) {
            pthread_mutex_lock(&simdisk_state.fd_table_lock);
            if (simdisk_state.fd_table[fd].kind == FD_STDIO_BACKED) {
                simdisk_state.fd_table[fd].remote_off = SIMDISK_REMOTE_OFF_UNKNOWN;
            }
            pthread_mutex_unlock(&simdisk_state.fd_table_lock);
        }
    }

    uint32_t io_flags = positional ? SIMDISK_IO_AT_OFFSET : SIMDISK_IO_SEQUENTIAL;
    if (count == 0) {
        SimdiskRespHdr resp;
        if (simdisk_rpc(SIMDISK_OP_WRITE, io_flags, fd, (int64_t)offset, 0, NULL, 0, &resp, NULL, 0,
                        NULL) != 0) {
            return -1;
        }
        return 0;
    }

    const uint8_t *src = (const uint8_t *)buf;
    size_t total = 0;
    while (total < count) {
        uint32_t chunk = (count - total) > SIMDISK_MAX_CHUNK_BYTES
                             ? SIMDISK_MAX_CHUNK_BYTES
                             : (uint32_t)(count - total);
        SimdiskRespHdr resp;
        int64_t off_arg = positional ? (int64_t)(offset + (off64_t)total) : 0;
        if (simdisk_rpc(SIMDISK_OP_WRITE, io_flags, fd, off_arg, 0, src + total, chunk, &resp, NULL,
                        0, NULL) != 0) {
            if (total > 0) return (ssize_t)total;
            return -1;
        }
        if (resp.ret_val <= 0) break;
        total += (size_t)resp.ret_val;
        if ((uint32_t)resp.ret_val < chunk) break; /* Short write: stop immediately. */
    }
    return (ssize_t)total;
}

ssize_t write(int fd, const void *buf, size_t count) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.write_f(fd, buf, count);
    return simdisk_write_common(fd, buf, count, 0, 0);
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.pwrite_f(fd, buf, count, offset);
    return simdisk_write_common(fd, buf, count, 1, (off64_t)offset);
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off64_t offset) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.pwrite64_f
                   ? simdisk_state.syms.pwrite64_f(fd, buf, count, offset)
                   : simdisk_state.syms.pwrite_f(fd, buf, count, (off_t)offset);
    }
    return simdisk_write_common(fd, buf, count, 1, offset);
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.writev_f(fd, iov, iovcnt);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.writev_f(fd, iov, iovcnt);
    }
    if (iovcnt < 0 || iovcnt > IOV_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (iovcnt == 0) return 0;

    size_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len > (size_t)SSIZE_MAX - total) {
            errno = EINVAL;
            return -1;
        }
        total += iov[i].iov_len;
    }
    if (total == 0) {
        return simdisk_write_common(fd, NULL, 0, 0, 0);
    }

    uint8_t stack_buf[SIMDISK_STACK_IO_BUF];
    uint8_t *flat = total <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(total);
    if (!flat) {
        errno = ENOMEM;
        return -1;
    }

    size_t pos = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len > 0) {
            memcpy(flat + pos, iov[i].iov_base, iov[i].iov_len);
            pos += iov[i].iov_len;
        }
    }
    ssize_t written = simdisk_write_common(fd, flat, total, 0, 0);
    if (flat != stack_buf) free(flat);
    return written;
}

static off64_t simdisk_lseek_common(int fd, off64_t offset, int whence) {
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.lseek64_f
                   ? simdisk_state.syms.lseek64_f(fd, offset, whence)
                   : (off64_t)simdisk_state.syms.lseek_f(fd, (off_t)offset, whence);
    }
    uint32_t wwhence = 0;
    if (host_whence_to_wire(whence, &wwhence) != 0) {
        errno = EINVAL;
        return (off64_t)-1;
    }
    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_LSEEK, wwhence, fd, (int64_t)offset, 0, NULL, 0, &resp, NULL, 0,
                    NULL) != 0) {
        return (off64_t)-1;
    }
    if (e.kind == FD_STDIO_BACKED) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        if (simdisk_state.fd_table[fd].kind == FD_STDIO_BACKED) {
            simdisk_state.fd_table[fd].remote_off = (uint64_t)resp.ret_val;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }
    return (off64_t)resp.ret_val;
}

off_t lseek(int fd, off_t offset, int whence) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.lseek_f(fd, offset, whence);
    return (off_t)simdisk_lseek_common(fd, (off64_t)offset, whence);
}

off64_t lseek64(int fd, off64_t offset, int whence) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.lseek64_f
                   ? simdisk_state.syms.lseek64_f(fd, offset, whence)
                   : (off64_t)simdisk_state.syms.lseek_f(fd, (off_t)offset, whence);
    }
    return simdisk_lseek_common(fd, offset, whence);
}

static int simdisk_truncate_common(const char *path, off64_t length) {
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(AT_FDCWD, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        int r = simdisk_state.syms.truncate64_f
                    ? simdisk_state.syms.truncate64_f(path, length)
                    : simdisk_state.syms.truncate_f(path, (off_t)length);
        int saved = errno;
        in_preload--;
        errno = saved;
        return r;
    }
    if (length < 0) {
        errno = EINVAL;
        return -1;
    }
    SimdiskRespHdr resp;
    return simdisk_rpc(SIMDISK_OP_TRUNCATE_PATH, 0, -1, (int64_t)length, 0, rp.rel_path,
                       (uint32_t)strlen(rp.rel_path), &resp, NULL, 0, NULL);
}

int truncate(const char *path, off_t length) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.truncate_f(path, length);
    return simdisk_truncate_common(path, (off64_t)length);
}

int truncate64(const char *path, off64_t length) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.truncate64_f
                   ? simdisk_state.syms.truncate64_f(path, length)
                   : simdisk_state.syms.truncate_f(path, (off_t)length);
    }
    return simdisk_truncate_common(path, length);
}

static int simdisk_ftruncate_common(int fd, off64_t length) {
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.ftruncate64_f
                   ? simdisk_state.syms.ftruncate64_f(fd, length)
                   : simdisk_state.syms.ftruncate_f(fd, (off_t)length);
    }
    if (length < 0) {
        errno = EINVAL;
        return -1;
    }
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) return -1;
    }
    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_FTRUNCATE, 0, fd, (int64_t)length, 0, NULL, 0, &resp, NULL, 0,
                    NULL) != 0) {
        return -1;
    }
    if (e.kind == FD_STDIO_BACKED) {
        in_preload++;
        (void)simdisk_state.syms.ftruncate_f(fd, (off_t)length);
        in_preload--;
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        if (simdisk_state.fd_table[fd].kind == FD_STDIO_BACKED) {
            simdisk_state.fd_table[fd].remote_size = (uint64_t)length;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }
    return 0;
}

int ftruncate(int fd, off_t length) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.ftruncate_f(fd, length);
    return simdisk_ftruncate_common(fd, (off64_t)length);
}

int ftruncate64(int fd, off64_t length) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.ftruncate64_f
                   ? simdisk_state.syms.ftruncate64_f(fd, length)
                   : simdisk_state.syms.ftruncate_f(fd, (off_t)length);
    }
    return simdisk_ftruncate_common(fd, length);
}

int fsync(int fd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fsync_f(fd);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.fsync_f(fd);
    }
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) return -1;
    }
    if (simdisk_state.planted_skip_manifest_dir_fsync && e.is_dir && e.is_aof_dir) {
        return 0;
    }
    if (simdisk_state.planted_skip_aof_fdatasync && !e.is_dir && e.is_aof_incr) {
        return 0;
    }
    if (simdisk_state.planted_skip_nodes_conf_fsync && !e.is_dir && e.is_nodes_conf) {
        return 0;
    }
    SimdiskRespHdr resp;
    return simdisk_rpc(SIMDISK_OP_FSYNC, 0, fd, 0, 0, NULL, 0, &resp, NULL, 0, NULL);
}

int fdatasync(int fd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fdatasync_f(fd);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.fdatasync_f(fd);
    }
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) return -1;
    }
    if (simdisk_state.planted_skip_manifest_dir_fsync && e.is_dir && e.is_aof_dir) {
        return 0;
    }
    if (simdisk_state.planted_skip_aof_fdatasync && !e.is_dir && e.is_aof_incr) {
        return 0;
    }
    if (simdisk_state.planted_skip_nodes_conf_fsync && !e.is_dir && e.is_nodes_conf) {
        return 0;
    }
    SimdiskRespHdr resp;
    return simdisk_rpc(SIMDISK_OP_FDATASYNC, 0, fd, 0, 0, NULL, 0, &resp, NULL, 0, NULL);
}

int sync_file_range(int fd, off64_t offset, off64_t nbytes, unsigned int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.sync_file_range_f(fd, offset, nbytes, flags);
    }
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.sync_file_range_f(fd, offset, nbytes, flags);
    }
    if (offset < 0 || nbytes < 0) {
        errno = EINVAL;
        return -1;
    }
    /* sync_file_range is a writeback hint and never promotes durable_data. */
    if (e.kind == FD_STDIO_BACKED) {
        if (simdisk_stdio_sync(fd, e.fp, 0) != 0) return -1;
    }
    return 0;
}

int posix_fadvise(int fd, off_t offset, off_t len, int advice) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.posix_fadvise_f(fd, offset, len, advice);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.posix_fadvise_f(fd, offset, len, advice);
    }
    if (len < 0) return EINVAL;
    return 0;
}

int posix_fadvise64(int fd, off64_t offset, off64_t len, int advice) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.posix_fadvise64_f
                   ? simdisk_state.syms.posix_fadvise64_f(fd, offset, len, advice)
                   : simdisk_state.syms.posix_fadvise_f(fd, (off_t)offset, (off_t)len, advice);
    }
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.posix_fadvise64_f
                   ? simdisk_state.syms.posix_fadvise64_f(fd, offset, len, advice)
                   : simdisk_state.syms.posix_fadvise_f(fd, (off_t)offset, (off_t)len, advice);
    }
    if (len < 0) return EINVAL;
    return 0;
}

int flock(int fd, int operation) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.flock_f(fd, operation);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.flock_f(fd, operation);
    }
    uint32_t wf = 0;
    if (operation & LOCK_SH) wf |= SIMDISK_LOCK_SH;
    if (operation & LOCK_EX) wf |= SIMDISK_LOCK_EX;
    if (operation & LOCK_NB) wf |= SIMDISK_LOCK_NB;
    if (operation & LOCK_UN) wf |= SIMDISK_LOCK_UN;
    SimdiskRespHdr resp;
    return simdisk_rpc(SIMDISK_OP_FLOCK, wf, fd, 0, 0, NULL, 0, &resp, NULL, 0, NULL);
}

int rename(const char *oldpath, const char *newpath) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.rename_f(oldpath, newpath);
    return simdisk_rename_common(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0);
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.renameat_f(olddirfd, oldpath, newdirfd, newpath);
    }
    return simdisk_rename_common(olddirfd, oldpath, newdirfd, newpath, 0);
}

int renameat2(int olddirfd,
              const char *oldpath,
              int newdirfd,
              const char *newpath,
              unsigned int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.renameat2_f(olddirfd, oldpath, newdirfd, newpath, flags);
    }
    return simdisk_rename_common(olddirfd, oldpath, newdirfd, newpath, flags);
}

int unlink(const char *path) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.unlink_f(path);
    return simdisk_unlink_common(AT_FDCWD, path, 0);
}

int unlinkat(int dirfd, const char *path, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.unlinkat_f(dirfd, path, flags);
    return simdisk_unlink_common(dirfd, path, flags);
}

int mkdir(const char *path, mode_t mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.mkdir_f(path, mode);
    return simdisk_mkdir_common(AT_FDCWD, path, mode);
}

int mkdirat(int dirfd, const char *path, mode_t mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.mkdirat_f(dirfd, path, mode);
    return simdisk_mkdir_common(dirfd, path, mode);
}

int rmdir(const char *path) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.rmdir_f(path);
    return simdisk_unlink_common(AT_FDCWD, path, AT_REMOVEDIR);
}

static int simdisk_access_common(int dirfd, const char *path, int mode, int flags) {
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(dirfd, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        int r = (dirfd == AT_FDCWD && flags == 0)
                    ? simdisk_state.syms.access_f(path, mode)
                    : simdisk_state.syms.faccessat_f(dirfd, path, mode, flags);
        int saved = errno;
        in_preload--;
        errno = saved;
        return r;
    }
    uint32_t wmode = SIMDISK_F_OK;
    if (mode & X_OK) wmode |= SIMDISK_X_OK;
    if (mode & W_OK) wmode |= SIMDISK_W_OK;
    if (mode & R_OK) wmode |= SIMDISK_R_OK;
    SimdiskRespHdr resp;
    return simdisk_rpc(SIMDISK_OP_ACCESS, wmode, -1, 0, 0, rp.rel_path,
                       (uint32_t)strlen(rp.rel_path), &resp, NULL, 0, NULL);
}

int access(const char *path, int mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.access_f(path, mode);
    return simdisk_access_common(AT_FDCWD, path, mode, 0);
}

int faccessat(int dirfd, const char *path, int mode, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.faccessat_f(dirfd, path, mode, flags);
    return simdisk_access_common(dirfd, path, mode, flags);
}

int chdir(const char *path) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.chdir_f(path);

    struct simdiskResolvedPath rp;
    simdisk_resolve_path(AT_FDCWD, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return -1;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        int r = simdisk_state.syms.chdir_f(path);
        int saved = errno;
        if (r == 0) {
            char cwd[PATH_MAX];
            if (simdisk_state.syms.getcwd_f && simdisk_state.syms.getcwd_f(cwd, sizeof(cwd)) != NULL) {
                char norm[PATH_MAX];
                if (normalize_abs_path(cwd, norm, sizeof(norm)) == 0) {
                    simdisk_set_cwd(norm);
                }
            }
        }
        in_preload--;
        errno = saved;
        return r;
    }

    SimdiskWireStat ws;
    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_STAT, 0, -1, 0, 0, rp.rel_path, (uint32_t)strlen(rp.rel_path), &resp,
                    &ws, sizeof(ws), NULL) != 0) {
        return -1;
    }
    if (!S_ISDIR(ws.mode)) {
        errno = ENOTDIR;
        return -1;
    }
    simdisk_set_cwd(rp.norm_abs);
    return 0;
}

int fchdir(int fd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fchdir_f(fd);

    int tracked = 0;
    int is_dir = 0;
    char target[PATH_MAX];
    if (fd >= 0 && fd < SIMDISK_MAX_TRACKED_FDS) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *e = &simdisk_state.fd_table[fd];
        if (e->kind != FD_UNUSED) {
            tracked = 1;
            is_dir = e->is_dir;
            if (is_dir) {
                int tn;
                if (e->dir_rel_path && e->dir_rel_path[0] != '\0') {
                    tn = snprintf(target, sizeof(target), "%s/%s", simdisk_state.simdisk_dir,
                                  e->dir_rel_path);
                } else {
                    tn = snprintf(target, sizeof(target), "%s", simdisk_state.simdisk_dir);
                }
                if (tn < 0 || (size_t)tn >= sizeof(target)) {
                    pthread_mutex_unlock(&simdisk_state.fd_table_lock);
                    errno = ENAMETOOLONG;
                    return -1;
                }
            }
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }

    if (!tracked) {
        in_preload++;
        int r = simdisk_state.syms.fchdir_f(fd);
        int saved = errno;
        if (r == 0) {
            char cwd[PATH_MAX];
            if (simdisk_state.syms.getcwd_f && simdisk_state.syms.getcwd_f(cwd, sizeof(cwd)) != NULL) {
                char norm[PATH_MAX];
                if (normalize_abs_path(cwd, norm, sizeof(norm)) == 0) {
                    simdisk_set_cwd(norm);
                }
            }
        }
        in_preload--;
        errno = saved;
        return r;
    }

    if (!is_dir) {
        errno = ENOTDIR;
        return -1;
    }
    simdisk_set_cwd(target);
    return 0;
}

char *getcwd(char *buf, size_t size) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.getcwd_f(buf, size);

    if (buf != NULL && size == 0) {
        errno = EINVAL;
        return NULL;
    }

    char cwd[PATH_MAX];
    if (simdisk_get_cwd(cwd, sizeof(cwd)) != 0) {
        errno = ERANGE;
        return NULL;
    }
    size_t need = strlen(cwd) + 1;

    if (buf == NULL) {
        if (size != 0 && size < need) {
            errno = ERANGE;
            return NULL;
        }
        size_t alloc_sz = (size != 0) ? size : need;
        char *out = (char *)malloc(alloc_sz);
        if (out == NULL) {
            errno = ENOMEM;
            return NULL;
        }
        memcpy(out, cwd, need);
        return out;
    }

    if (size < need) {
        errno = ERANGE;
        return NULL;
    }
    memcpy(buf, cwd, need);
    return buf;
}

char *__getcwd_chk(char *buf, size_t size, size_t buflen) {
    if (size > buflen) {
        abort();
    }
    return getcwd(buf, size);
}

char *get_current_dir_name(void) {
    return getcwd(NULL, 0);
}

/* --------------------------------------------------------------------------
 * Directory stream interposition (opendir / fdopendir / readdir / closedir / dirfd)
 * -------------------------------------------------------------------------- */

static int dir_table_register(struct simdiskDirHandle *dh) {
    pthread_mutex_lock(&simdisk_state.dir_table_lock);
    for (int i = 0; i < SIMDISK_MAX_TRACKED_DIRS; i++) {
        if (simdisk_state.dir_table[i] == NULL) {
            simdisk_state.dir_table[i] = dh;
            pthread_mutex_unlock(&simdisk_state.dir_table_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&simdisk_state.dir_table_lock);
    return -1;
}

static struct simdiskDirHandle *dir_table_find(DIR *dp) {
    if (!dp) return NULL;
    pthread_mutex_lock(&simdisk_state.dir_table_lock);
    for (int i = 0; i < SIMDISK_MAX_TRACKED_DIRS; i++) {
        if ((DIR *)simdisk_state.dir_table[i] == dp) {
            struct simdiskDirHandle *found = simdisk_state.dir_table[i];
            pthread_mutex_unlock(&simdisk_state.dir_table_lock);
            return found;
        }
    }
    pthread_mutex_unlock(&simdisk_state.dir_table_lock);
    return NULL;
}

static struct simdiskDirHandle *dir_table_remove(DIR *dp) {
    if (!dp) return NULL;
    pthread_mutex_lock(&simdisk_state.dir_table_lock);
    for (int i = 0; i < SIMDISK_MAX_TRACKED_DIRS; i++) {
        if ((DIR *)simdisk_state.dir_table[i] == dp) {
            struct simdiskDirHandle *found = simdisk_state.dir_table[i];
            simdisk_state.dir_table[i] = NULL;
            pthread_mutex_unlock(&simdisk_state.dir_table_lock);
            return found;
        }
    }
    pthread_mutex_unlock(&simdisk_state.dir_table_lock);
    return NULL;
}

static int simdisk_load_dir_entries(struct simdiskDirHandle *dh) {
    SimdiskRespHdr resp;
    uint8_t *payload = NULL;
    if (simdisk_rpc(SIMDISK_OP_READDIR, 0, dh->fd, 0, 0, NULL, 0, &resp, NULL, 0, &payload) != 0) {
        return -1;
    }
    if (!payload || resp.payload_len < 4) {
        free(payload);
        errno = EIO;
        return -1;
    }

    uint32_t count = 0;
    memcpy(&count, payload, 4);
    size_t pos = 4;

    struct simdiskDirentItem *items = NULL;
    if (count > 0) {
        items = (struct simdiskDirentItem *)calloc(count, sizeof(*items));
        if (!items) {
            free(payload);
            errno = ENOMEM;
            return -1;
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        if (pos + 11 > resp.payload_len) {
            free(items);
            free(payload);
            errno = EIO;
            return -1;
        }
        uint64_t ino = 0;
        uint8_t is_dir = 0;
        uint16_t name_len = 0;
        memcpy(&ino, payload + pos, 8);
        pos += 8;
        is_dir = payload[pos++];
        memcpy(&name_len, payload + pos, 2);
        pos += 2;
        if (pos + name_len > resp.payload_len) {
            free(items);
            free(payload);
            errno = EIO;
            return -1;
        }
        size_t copy_len = name_len < NAME_MAX ? name_len : NAME_MAX;
        items[i].ino = ino;
        items[i].is_dir = is_dir;
        memcpy(items[i].name, payload + pos, copy_len);
        items[i].name[copy_len] = '\0';
        pos += name_len;
    }

    free(payload);
    free(dh->items);
    dh->items = items;
    dh->count = count;
    dh->idx = 0;
    return 0;
}

DIR *opendir(const char *name) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.opendir_f(name);

    struct simdiskResolvedPath rp;
    simdisk_resolve_path(AT_FDCWD, name, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return NULL;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        DIR *dp = simdisk_state.syms.opendir_f(name);
        int saved = errno;
        in_preload--;
        errno = saved;
        return dp;
    }

    int fd = simdisk_open_common(AT_FDCWD, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return NULL;

    struct simdiskDirHandle *dh = (struct simdiskDirHandle *)calloc(1, sizeof(*dh));
    if (!dh) {
        close(fd);
        errno = ENOMEM;
        return NULL;
    }
    dh->fd = fd;
    if (simdisk_load_dir_entries(dh) != 0) {
        int saved = errno;
        free(dh->items);
        free(dh);
        close(fd);
        errno = saved;
        return NULL;
    }
    if (dir_table_register(dh) != 0) {
        free(dh->items);
        free(dh);
        close(fd);
        errno = EMFILE;
        return NULL;
    }
    return (DIR *)dh;
}

DIR *fdopendir(int fd) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fdopendir_f(fd);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.fdopendir_f(fd);
    }
    if (!e.is_dir) {
        errno = ENOTDIR;
        return NULL;
    }

    struct simdiskDirHandle *dh = (struct simdiskDirHandle *)calloc(1, sizeof(*dh));
    if (!dh) {
        errno = ENOMEM;
        return NULL;
    }
    dh->fd = fd;
    if (simdisk_load_dir_entries(dh) != 0) {
        int saved = errno;
        free(dh->items);
        free(dh);
        errno = saved;
        return NULL;
    }
    if (dir_table_register(dh) != 0) {
        free(dh->items);
        free(dh);
        errno = EMFILE;
        return NULL;
    }
    return (DIR *)dh;
}

struct dirent *readdir(DIR *dirp) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.readdir_f(dirp);

    struct simdiskDirHandle *dh = dir_table_find(dirp);
    if (!dh) {
        return simdisk_state.syms.readdir_f(dirp);
    }
    if (dh->idx >= dh->count) {
        return NULL; /* EOF: preserve errno per POSIX. */
    }
    const struct simdiskDirentItem *it = &dh->items[dh->idx++];
    memset(&dh->cur_ent, 0, sizeof(dh->cur_ent));
    dh->cur_ent.d_ino = (ino_t)it->ino;
    dh->cur_ent.d_off = (off_t)dh->idx;
    dh->cur_ent.d_reclen = (unsigned short)sizeof(dh->cur_ent);
    dh->cur_ent.d_type = it->is_dir ? DT_DIR : DT_REG;
    snprintf(dh->cur_ent.d_name, sizeof(dh->cur_ent.d_name), "%s", it->name);
    return &dh->cur_ent;
}

struct dirent64 *readdir64(DIR *dirp) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.readdir64_f(dirp);
    }

    struct simdiskDirHandle *dh = dir_table_find(dirp);
    if (!dh) {
        return simdisk_state.syms.readdir64_f(dirp);
    }
    if (dh->idx >= dh->count) {
        return NULL; /* EOF: preserve errno per POSIX. */
    }
    const struct simdiskDirentItem *it = &dh->items[dh->idx++];
    memset(&dh->cur_ent64, 0, sizeof(dh->cur_ent64));
    dh->cur_ent64.d_ino = (ino64_t)it->ino;
    dh->cur_ent64.d_off = (off64_t)dh->idx;
    dh->cur_ent64.d_reclen = (unsigned short)sizeof(dh->cur_ent64);
    dh->cur_ent64.d_type = it->is_dir ? DT_DIR : DT_REG;
    snprintf(dh->cur_ent64.d_name, sizeof(dh->cur_ent64.d_name), "%s", it->name);
    return &dh->cur_ent64;
}

int closedir(DIR *dirp) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.closedir_f(dirp);

    struct simdiskDirHandle *dh = dir_table_remove(dirp);
    if (!dh) {
        return simdisk_state.syms.closedir_f(dirp);
    }
    int fd = dh->fd;
    free(dh->items);
    free(dh);
    return close(fd);
}

int dirfd(DIR *dirp) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.dirfd_f(dirp);

    struct simdiskDirHandle *dh = dir_table_find(dirp);
    if (!dh) {
        return simdisk_state.syms.dirfd_f(dirp);
    }
    return dh->fd;
}

void rewinddir(DIR *dirp) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        simdisk_state.syms.rewinddir_f(dirp);
        return;
    }
    struct simdiskDirHandle *dh = dir_table_find(dirp);
    if (!dh) {
        simdisk_state.syms.rewinddir_f(dirp);
        return;
    }
    (void)simdisk_load_dir_entries(dh);
}

/* --------------------------------------------------------------------------
 * Stat ABI interposition (glibc >= 2.34 and legacy < 2.33 __xstat*)
 * -------------------------------------------------------------------------- */

int stat(const char *path, struct stat *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.stat_f(path, buf);

    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) return simdisk_state.syms.stat_f(path, buf);
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int stat64(const char *path, struct stat64 *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.stat64_f(path, buf);

    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) return simdisk_state.syms.stat64_f(path, buf);
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int lstat(const char *path, struct stat *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.lstat_f(path, buf);

    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) return simdisk_state.syms.lstat_f(path, buf);
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int lstat64(const char *path, struct stat64 *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.lstat64_f(path, buf);

    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) return simdisk_state.syms.lstat64_f(path, buf);
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int fstat(int fd, struct stat *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fstat_f(fd, buf);

    SimdiskWireStat ws;
    int r = simdisk_fstat_fd_wire(fd, &ws);
    if (r == 1) return simdisk_state.syms.fstat_f(fd, buf);
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int fstat64(int fd, struct stat64 *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fstat64_f(fd, buf);

    SimdiskWireStat ws;
    int r = simdisk_fstat_fd_wire(fd, &ws);
    if (r == 1) return simdisk_state.syms.fstat64_f(fd, buf);
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fstatat_f(dirfd, path, buf, flags);

#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path != NULL && path[0] == '\0') {
        return fstat(dirfd, buf);
    }
#endif
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(dirfd, path, &ws);
    if (r == 1) return simdisk_state.syms.fstatat_f(dirfd, path, buf, flags);
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int fstatat64(int dirfd, const char *path, struct stat64 *buf, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fstatat64_f(dirfd, path, buf, flags);

#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path != NULL && path[0] == '\0') {
        return fstat64(dirfd, buf);
    }
#endif
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(dirfd, path, &ws);
    if (r == 1) return simdisk_state.syms.fstatat64_f(dirfd, path, buf, flags);
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int __xstat(int ver, const char *path, struct stat *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.xstat_f) return simdisk_state.syms.xstat_f(ver, path, buf);
        return simdisk_state.syms.stat_f(path, buf);
    }
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) {
        if (simdisk_state.syms.xstat_f) return simdisk_state.syms.xstat_f(ver, path, buf);
        return simdisk_state.syms.stat_f(path, buf);
    }
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int __xstat64(int ver, const char *path, struct stat64 *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.xstat64_f) return simdisk_state.syms.xstat64_f(ver, path, buf);
        return simdisk_state.syms.stat64_f(path, buf);
    }
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) {
        if (simdisk_state.syms.xstat64_f) return simdisk_state.syms.xstat64_f(ver, path, buf);
        return simdisk_state.syms.stat64_f(path, buf);
    }
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int __lxstat(int ver, const char *path, struct stat *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.lxstat_f) return simdisk_state.syms.lxstat_f(ver, path, buf);
        return simdisk_state.syms.lstat_f(path, buf);
    }
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) {
        if (simdisk_state.syms.lxstat_f) return simdisk_state.syms.lxstat_f(ver, path, buf);
        return simdisk_state.syms.lstat_f(path, buf);
    }
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int __lxstat64(int ver, const char *path, struct stat64 *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.lxstat64_f) return simdisk_state.syms.lxstat64_f(ver, path, buf);
        return simdisk_state.syms.lstat64_f(path, buf);
    }
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(AT_FDCWD, path, &ws);
    if (r == 1) {
        if (simdisk_state.syms.lxstat64_f) return simdisk_state.syms.lxstat64_f(ver, path, buf);
        return simdisk_state.syms.lstat64_f(path, buf);
    }
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int __fxstat(int ver, int fd, struct stat *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.fxstat_f) return simdisk_state.syms.fxstat_f(ver, fd, buf);
        return simdisk_state.syms.fstat_f(fd, buf);
    }
    SimdiskWireStat ws;
    int r = simdisk_fstat_fd_wire(fd, &ws);
    if (r == 1) {
        if (simdisk_state.syms.fxstat_f) return simdisk_state.syms.fxstat_f(ver, fd, buf);
        return simdisk_state.syms.fstat_f(fd, buf);
    }
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int __fxstat64(int ver, int fd, struct stat64 *buf) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.fxstat64_f) return simdisk_state.syms.fxstat64_f(ver, fd, buf);
        return simdisk_state.syms.fstat64_f(fd, buf);
    }
    SimdiskWireStat ws;
    int r = simdisk_fstat_fd_wire(fd, &ws);
    if (r == 1) {
        if (simdisk_state.syms.fxstat64_f) return simdisk_state.syms.fxstat64_f(ver, fd, buf);
        return simdisk_state.syms.fstat64_f(fd, buf);
    }
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

int __fxstatat(int ver, int dirfd, const char *path, struct stat *buf, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.fxstatat_f) {
            return simdisk_state.syms.fxstatat_f(ver, dirfd, path, buf, flags);
        }
        return simdisk_state.syms.fstatat_f(dirfd, path, buf, flags);
    }
#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path != NULL && path[0] == '\0') {
        return __fxstat(ver, dirfd, buf);
    }
#endif
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(dirfd, path, &ws);
    if (r == 1) {
        if (simdisk_state.syms.fxstatat_f) {
            return simdisk_state.syms.fxstatat_f(ver, dirfd, path, buf, flags);
        }
        return simdisk_state.syms.fstatat_f(dirfd, path, buf, flags);
    }
    if (r != 0) return -1;
    fill_stat_from_wire(buf, &ws);
    return 0;
}

int __fxstatat64(int ver, int dirfd, const char *path, struct stat64 *buf, int flags) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        if (simdisk_state.syms.fxstatat64_f) {
            return simdisk_state.syms.fxstatat64_f(ver, dirfd, path, buf, flags);
        }
        return simdisk_state.syms.fstatat64_f(dirfd, path, buf, flags);
    }
#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path != NULL && path[0] == '\0') {
        return __fxstat64(ver, dirfd, buf);
    }
#endif
    SimdiskWireStat ws;
    int r = simdisk_stat_path_wire(dirfd, path, &ws);
    if (r == 1) {
        if (simdisk_state.syms.fxstatat64_f) {
            return simdisk_state.syms.fxstatat64_f(ver, dirfd, path, buf, flags);
        }
        return simdisk_state.syms.fstatat64_f(dirfd, path, buf, flags);
    }
    if (r != 0) return -1;
    fill_stat64_from_wire(buf, &ws);
    return 0;
}

/* --------------------------------------------------------------------------
 * Stdio (FILE *) interposition preserving valid fileno(fp) & Fix #14 fseeko
 * -------------------------------------------------------------------------- */

static int parse_fopen_mode(const char *mode,
                            uint32_t *wire_flags_out,
                            int *writable_out,
                            int *append_out,
                            int *trunc_out,
                            int *cloexec_out,
                            char *clean_mode,
                            size_t clean_cap) {
    if (!mode || mode[0] == '\0') return -1;
    char primary = mode[0];
    int plus = 0;
    int excl = 0;
    int cloexec = 0;
    size_t ci = 0;

    if (primary != 'r' && primary != 'w' && primary != 'a') return -1;
    if (ci + 1 < clean_cap) clean_mode[ci++] = primary;

    for (const char *p = mode + 1; *p != '\0'; p++) {
        if (*p == '+') {
            plus = 1;
            if (ci + 1 < clean_cap) clean_mode[ci++] = '+';
        } else if (*p == 'b') {
            if (ci + 1 < clean_cap) clean_mode[ci++] = 'b';
        } else if (*p == 'x') {
            excl = 1;
        } else if (*p == 'e') {
            cloexec = 1;
            if (ci + 1 < clean_cap) clean_mode[ci++] = 'e';
        }
    }
    clean_mode[ci] = '\0';

    uint32_t wf = 0;
    if (primary == 'r') {
        wf = plus ? SIMDISK_O_RDWR : SIMDISK_O_RDONLY;
    } else if (primary == 'w') {
        wf = (plus ? SIMDISK_O_RDWR : SIMDISK_O_WRONLY) | SIMDISK_O_CREAT | SIMDISK_O_TRUNC;
        if (excl) wf |= SIMDISK_O_EXCL;
    } else {
        wf = (plus ? SIMDISK_O_RDWR : SIMDISK_O_WRONLY) | SIMDISK_O_CREAT | SIMDISK_O_APPEND;
        if (excl) wf |= SIMDISK_O_EXCL;
    }

    *wire_flags_out = wf;
    *writable_out = (primary == 'w' || primary == 'a' || plus);
    *append_out = (primary == 'a');
    *trunc_out = (primary == 'w');
    *cloexec_out = cloexec;
    return 0;
}

static FILE *simdisk_fopen_common(const char *path, const char *mode, int is_64) {
    struct simdiskResolvedPath rp;
    simdisk_resolve_path(AT_FDCWD, path, &rp);
    if (rp.match == PATH_ERROR) {
        errno = rp.err_no;
        return NULL;
    }
    if (rp.match == PATH_OUTSIDE) {
        in_preload++;
        fopen_fn fn = (is_64 && simdisk_state.syms.fopen64_f) ? simdisk_state.syms.fopen64_f
                                                              : simdisk_state.syms.fopen_f;
        FILE *fp = fn(path, mode);
        int saved = errno;
        in_preload--;
        errno = saved;
        return fp;
    }

    uint32_t wf = 0;
    int writable = 0;
    int append = 0;
    int trunc = 0;
    int cloexec = 0;
    char clean_mode[16];
    if (parse_fopen_mode(mode, &wf, &writable, &append, &trunc, &cloexec, clean_mode,
                         sizeof(clean_mode)) != 0) {
        errno = EINVAL;
        return NULL;
    }

    if (rp.trailing_slash && rp.rel_path[0] != '\0') {
        if (writable || trunc || (wf & SIMDISK_O_CREAT)) {
            errno = EISDIR;
            return NULL;
        }
        wf |= SIMDISK_O_DIRECTORY;
    }

    int scratch_fd = create_unlinked_scratch_fd(cloexec);
    if (scratch_fd < 0) return NULL;
    if (scratch_fd >= SIMDISK_MAX_TRACKED_FDS) {
        in_preload++;
        simdisk_state.syms.close_f(scratch_fd);
        in_preload--;
        errno = EMFILE;
        return NULL;
    }

    SimdiskRespHdr resp;
    if (simdisk_rpc(SIMDISK_OP_OPEN, wf, scratch_fd, 0, 0666u, rp.rel_path,
                    (uint32_t)strlen(rp.rel_path), &resp, NULL, 0, NULL) != 0) {
        int saved = errno;
        in_preload++;
        simdisk_state.syms.close_f(scratch_fd);
        in_preload--;
        errno = saved;
        return NULL;
    }

    int is_dir = (resp.reserved & SIMDISK_RESP_FLAG_IS_DIR) != 0;
    uint64_t initial_size = 0;
    if (!trunc && !is_dir) {
        /* If opened WRONLY|APPEND ("a"), query STAT for remote_size so appends stream from EOF. */
        if ((wf & SIMDISK_O_ACCMODE) == SIMDISK_O_WRONLY) {
            SimdiskWireStat ws;
            SimdiskRespHdr sresp;
            if (simdisk_rpc(SIMDISK_OP_FSTAT, 0, scratch_fd, 0, 0, NULL, 0, &sresp, &ws, sizeof(ws),
                            NULL) == 0 &&
                sresp.payload_len >= sizeof(ws)) {
                initial_size = ws.size;
                in_preload++;
                (void)simdisk_state.syms.ftruncate_f(scratch_fd, (off_t)initial_size);
                in_preload--;
            }
        } else {
            if (simdisk_populate_scratch_from_remote(scratch_fd, &initial_size) != 0) {
                int saved = errno;
                SimdiskRespHdr cresp;
                (void)simdisk_rpc(SIMDISK_OP_CLOSE, 0, scratch_fd, 0, 0, NULL, 0, &cresp, NULL, 0,
                                  NULL);
                in_preload++;
                simdisk_state.syms.close_f(scratch_fd);
                in_preload--;
                errno = saved;
                return NULL;
            }
        }
    }

    in_preload++;
    if (append) {
        int fl = fcntl(scratch_fd, F_GETFL);
        if (fl >= 0) (void)fcntl(scratch_fd, F_SETFL, fl | O_APPEND);
    }
    (void)simdisk_state.syms.lseek_f(scratch_fd, (append && !strchr(clean_mode, '+')) ? (off_t)initial_size : 0,
                                     SEEK_SET);
    FILE *fp = simdisk_state.syms.fdopen_f(scratch_fd, clean_mode);
    int fdopen_err = errno;
    in_preload--;

    if (!fp) {
        SimdiskRespHdr cresp;
        (void)simdisk_rpc(SIMDISK_OP_CLOSE, 0, scratch_fd, 0, 0, NULL, 0, &cresp, NULL, 0, NULL);
        in_preload++;
        simdisk_state.syms.close_f(scratch_fd);
        in_preload--;
        errno = fdopen_err;
        return NULL;
    }

    struct simdiskFdEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.kind = FD_STDIO_BACKED;
    entry.ofd_id = (uint64_t)resp.ret_val;
    entry.ino = resp.inode;
    entry.is_dir = is_dir;
    entry.is_aof_incr = (!is_dir && simdisk_is_aof_incr_rel_path(rp.rel_path));
    entry.is_aof_dir = (is_dir && simdisk_is_aof_dir_rel_path(rp.rel_path));
    entry.is_nodes_conf = (!is_dir && simdisk_is_nodes_conf_rel_path(rp.rel_path));
    entry.writable = writable;
    entry.append = append;
    entry.last_was_read = 0;
    entry.fp = fp;
    entry.synced_off = (append && !strchr(clean_mode, '+')) ? initial_size : 0;
    entry.remote_size = initial_size;
    entry.remote_off = (append && !strchr(clean_mode, '+')) ? initial_size : 0;
    fd_table_set(scratch_fd, &entry, is_dir ? rp.rel_path : NULL);
    return fp;
}

FILE *fopen(const char *path, const char *mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fopen_f(path, mode);
    return simdisk_fopen_common(path, mode, 0);
}

FILE *fopen64(const char *path, const char *mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        fopen_fn fn = simdisk_state.syms.fopen64_f ? simdisk_state.syms.fopen64_f
                                                   : simdisk_state.syms.fopen_f;
        return fn(path, mode);
    }
    return simdisk_fopen_common(path, mode, 1);
}

FILE *fdopen(int fd, const char *mode) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fdopen_f(fd, mode);

    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e)) {
        return simdisk_state.syms.fdopen_f(fd, mode);
    }

    uint32_t wf = 0;
    int writable = 0;
    int append = 0;
    int trunc = 0;
    int cloexec = 0;
    char clean_mode[16];
    if (parse_fopen_mode(mode, &wf, &writable, &append, &trunc, &cloexec, clean_mode,
                         sizeof(clean_mode)) != 0) {
        errno = EINVAL;
        return NULL;
    }
    (void)trunc;
    if (writable && !e.writable) {
        errno = EINVAL;
        return NULL;
    }

    if (e.kind == FD_RAW) {
        /* Upgrade raw placeholder fd in-place to an unlinked scratch file preserving fd number. */
        int cur_fdflags = fcntl(fd, F_GETFD);
        int keep_cloexec = (cur_fdflags >= 0 && (cur_fdflags & FD_CLOEXEC) != 0);

        SimdiskRespHdr lresp;
        int64_t cur_off = 0;
        if (simdisk_rpc(SIMDISK_OP_LSEEK, SIMDISK_SEEK_CUR, fd, 0, 0, NULL, 0, &lresp, NULL, 0,
                        NULL) == 0) {
            cur_off = lresp.ret_val;
        }

        int tmp_fd = create_unlinked_scratch_fd(keep_cloexec);
        if (tmp_fd < 0) return NULL;

        /* Populate tmp_fd via remote PREAD using original fd before replacing fd. */
        uint64_t remote_size = 0;
        if (!e.is_dir) {
            uint8_t *buf = (uint8_t *)malloc(65536);
            if (!buf) {
                in_preload++;
                simdisk_state.syms.close_f(tmp_fd);
                in_preload--;
                errno = ENOMEM;
                return NULL;
            }
            for (;;) {
                SimdiskRespHdr rresp;
                if (simdisk_rpc(SIMDISK_OP_PREAD, SIMDISK_IO_AT_OFFSET, fd, (int64_t)remote_size,
                                65536, NULL, 0, &rresp, buf, 65536, NULL) != 0) {
                    /* Write-only fd: fall back to fstat size. */
                    SimdiskWireStat ws;
                    SimdiskRespHdr sresp;
                    if (simdisk_rpc(SIMDISK_OP_FSTAT, 0, fd, 0, 0, NULL, 0, &sresp, &ws, sizeof(ws),
                                    NULL) == 0 &&
                        sresp.payload_len >= sizeof(ws)) {
                        remote_size = ws.size;
                        in_preload++;
                        (void)simdisk_state.syms.ftruncate_f(tmp_fd, (off_t)remote_size);
                        in_preload--;
                    }
                    break;
                }
                if (rresp.ret_val <= 0) break;
                size_t n = (size_t)rresp.ret_val;
                in_preload++;
                size_t wdone = 0;
                while (wdone < n) {
                    ssize_t w = simdisk_state.syms.pwrite_f(tmp_fd, buf + wdone, n - wdone,
                                                            (off_t)(remote_size + wdone));
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    wdone += (size_t)w;
                }
                in_preload--;
                remote_size += n;
                if (n < 65536) break;
            }
            free(buf);
        }

        in_preload++;
        if (append || e.append) {
            int fl = fcntl(tmp_fd, F_GETFL);
            if (fl >= 0) (void)fcntl(tmp_fd, F_SETFL, fl | O_APPEND);
        }
        (void)simdisk_state.syms.lseek_f(tmp_fd, (off_t)cur_off, SEEK_SET);
        int dup_r = simdisk_state.syms.dup2_f(tmp_fd, fd);
        int dup_err = errno;
        if (dup_r >= 0 && keep_cloexec) {
            (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
        simdisk_state.syms.close_f(tmp_fd);
        in_preload--;

        if (dup_r < 0) {
            errno = dup_err;
            return NULL;
        }

        in_preload++;
        FILE *fp = simdisk_state.syms.fdopen_f(fd, clean_mode);
        int fdopen_err = errno;
        in_preload--;
        if (!fp) {
            errno = fdopen_err;
            return NULL;
        }

        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
        slot->kind = FD_STDIO_BACKED;
        slot->fp = fp;
        slot->writable = writable;
        slot->append = (append || e.append);
        slot->last_was_read = 0;
        slot->synced_off = (uint64_t)cur_off;
        slot->remote_size = remote_size;
        slot->remote_off = (uint64_t)cur_off;
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
        return fp;
    }

    in_preload++;
    FILE *fp = simdisk_state.syms.fdopen_f(fd, clean_mode);
    int saved = errno;
    in_preload--;
    errno = saved;
    return fp;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fread_f(ptr, size, nmemb, stream);

    in_preload++;
    size_t n = simdisk_state.syms.fread_f(ptr, size, nmemb, stream);
    int saved = errno;
    int fd = fileno(stream);
    off_t pos = (fd >= 0) ? simdisk_state.syms.ftello_f(stream) : -1;
    in_preload--;

    if (fd >= 0 && fd < SIMDISK_MAX_TRACKED_FDS && pos >= 0) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
        if (slot->kind == FD_STDIO_BACKED && slot->fp == stream) {
            slot->synced_off = (uint64_t)pos;
            slot->last_was_read = 1;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }
    errno = saved;
    return n;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fwrite_f(ptr, size, nmemb, stream);

    int fd = fileno(stream);
    int tracked = 0;
    int writable = 0;
    uint64_t base_off = 0;
    if (fd >= 0 && fd < SIMDISK_MAX_TRACKED_FDS) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
        if (slot->kind == FD_STDIO_BACKED && slot->fp == stream) {
            slot->last_was_read = 0;
            tracked = 1;
            writable = slot->writable;
            base_off = slot->append ? slot->remote_size : slot->synced_off;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }

    in_preload++;
    size_t n = simdisk_state.syms.fwrite_f(ptr, size, nmemb, stream);
    int saved = errno;
    in_preload--;

    if (tracked && writable && n == nmemb && size > 0 && nmemb > 0) {
        in_preload++;
        off_t cur_pos = simdisk_state.syms.ftello_f(stream);
        in_preload--;
        if (cur_pos >= 0 && (uint64_t)cur_pos > base_off &&
            ((uint64_t)cur_pos - base_off) >= SIMDISK_STDIO_FLUSH_BYTES) {
            if (simdisk_stdio_sync(fd, stream, 1) != 0) {
                return 0;
            }
        }
    }

    errno = saved;
    return n;
}

int fflush(FILE *stream) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fflush_f(stream);

    if (stream == NULL) {
        in_preload++;
        int r = simdisk_state.syms.fflush_f(NULL);
        int saved = errno;
        in_preload--;
        if (r != 0) {
            errno = saved;
            return r;
        }
        /* Snapshot active stdio FDs and flush all dirty deltas without holding lock across RPC. */
        int active_fds[256];
        FILE *active_fps[256];
        size_t count = 0;
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        for (int i = 0; i < SIMDISK_MAX_TRACKED_FDS && count < 256; i++) {
            if (simdisk_state.fd_table[i].kind == FD_STDIO_BACKED &&
                simdisk_state.fd_table[i].writable) {
                active_fds[count] = i;
                active_fps[count] = simdisk_state.fd_table[i].fp;
                count++;
            }
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);

        int overall = 0;
        int first_err = 0;
        for (size_t i = 0; i < count; i++) {
            if (simdisk_stdio_sync(active_fds[i], active_fps[i], 0) != 0) {
                if (overall == 0) first_err = errno;
                overall = EOF;
            }
        }
        if (overall != 0) errno = first_err;
        return overall;
    }

    int fd = fileno(stream);
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e) || e.kind != FD_STDIO_BACKED || e.fp != stream) {
        return simdisk_state.syms.fflush_f(stream);
    }
    if (simdisk_stdio_sync(fd, stream, 1) != 0) {
        return EOF;
    }
    return 0;
}

int fclose(FILE *stream) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fclose_f(stream);

    int fd = fileno(stream);
    struct simdiskFdEntry e;
    if (!fd_table_get_copy(fd, &e) || e.kind != FD_STDIO_BACKED || e.fp != stream) {
        return simdisk_state.syms.fclose_f(stream);
    }

    int sync_rc = simdisk_stdio_sync(fd, stream, 1);
    int sync_err = errno;

    SimdiskRespHdr resp;
    int close_rpc_rc = simdisk_rpc(SIMDISK_OP_CLOSE, 0, fd, 0, 0, NULL, 0, &resp, NULL, 0, NULL);
    int close_rpc_err = errno;

    /* Clear FD table before real_fclose releases fd back to the kernel. */
    fd_table_clear(fd);

    in_preload++;
    int real_rc = simdisk_state.syms.fclose_f(stream);
    int real_err = errno;
    in_preload--;

    if (sync_rc != 0) {
        errno = sync_err;
        return EOF;
    }
    if (close_rpc_rc != 0) {
        errno = close_rpc_err;
        return EOF;
    }
    if (real_rc != 0) {
        errno = real_err;
        return EOF;
    }
    return 0;
}

/* Fix #14: flush pre-seek dirty range [synced_off .. cur_pos) before moving cursor,
 * then reset synced_off = ftello(fp) so backward overwrites stream via PWRITE. */
static int simdisk_fseek_common(FILE *stream, off64_t offset, int whence, int mode_kind) {
    int fd = stream ? fileno(stream) : -1;
    struct simdiskFdEntry e;
    int tracked = (fd_table_get_copy(fd, &e) && e.kind == FD_STDIO_BACKED && e.fp == stream);

    if (tracked && e.writable && !e.last_was_read) {
        if (simdisk_stdio_sync(fd, stream, 1) != 0) {
            return -1;
        }
    }

    in_preload++;
    int r;
    if (mode_kind == 0) {
        r = simdisk_state.syms.fseek_f(stream, (long)offset, whence);
    } else if (mode_kind == 1) {
        r = simdisk_state.syms.fseeko_f(stream, (off_t)offset, whence);
    } else {
        r = simdisk_state.syms.fseeko64_f
                ? simdisk_state.syms.fseeko64_f(stream, offset, whence)
                : simdisk_state.syms.fseeko_f(stream, (off_t)offset, whence);
    }
    int saved = errno;
    off_t new_pos = (tracked && r == 0) ? simdisk_state.syms.ftello_f(stream) : -1;
    in_preload--;

    if (tracked && r == 0 && new_pos >= 0) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
        if (slot->kind == FD_STDIO_BACKED && slot->fp == stream) {
            slot->synced_off = (uint64_t)new_pos;
            slot->last_was_read = 0;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }
    errno = saved;
    return r;
}

int fseek(FILE *stream, long offset, int whence) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fseek_f(stream, offset, whence);
    return simdisk_fseek_common(stream, (off64_t)offset, whence, 0);
}

int fseeko(FILE *stream, off_t offset, int whence) {
    simdisk_ensure_syms();
    if (!simdisk_active()) return simdisk_state.syms.fseeko_f(stream, offset, whence);
    return simdisk_fseek_common(stream, (off64_t)offset, whence, 1);
}

int fseeko64(FILE *stream, off64_t offset, int whence) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        return simdisk_state.syms.fseeko64_f
                   ? simdisk_state.syms.fseeko64_f(stream, offset, whence)
                   : simdisk_state.syms.fseeko_f(stream, (off_t)offset, whence);
    }
    return simdisk_fseek_common(stream, offset, whence, 2);
}

void rewind(FILE *stream) {
    simdisk_ensure_syms();
    if (!simdisk_active()) {
        simdisk_state.syms.rewind_f(stream);
        return;
    }

    int fd = fileno(stream);
    struct simdiskFdEntry e;
    int tracked = (fd_table_get_copy(fd, &e) && e.kind == FD_STDIO_BACKED && e.fp == stream);
    if (tracked && e.writable && !e.last_was_read) {
        (void)simdisk_stdio_sync(fd, stream, 1);
    }

    in_preload++;
    simdisk_state.syms.rewind_f(stream);
    in_preload--;

    if (tracked) {
        pthread_mutex_lock(&simdisk_state.fd_table_lock);
        struct simdiskFdEntry *slot = &simdisk_state.fd_table[fd];
        if (slot->kind == FD_STDIO_BACKED && slot->fp == stream) {
            slot->synced_off = 0;
            slot->last_was_read = 0;
        }
        pthread_mutex_unlock(&simdisk_state.fd_table_lock);
    }
}
