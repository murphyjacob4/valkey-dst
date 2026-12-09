/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define WORKER_MAX_HANDLES 4096

/* --------------------------------------------------------------------------
 * Minimal zero-dependency JSON parser for line-delimited commands
 * -------------------------------------------------------------------------- */

enum jsonType {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_INT,
    JSON_STR,
    JSON_ARRAY,
    JSON_OBJECT
};

struct jsonVal;

struct jsonField {
    char *key;
    struct jsonVal *val;
};

struct jsonVal {
    enum jsonType type;
    int bool_val;
    int64_t int_val;
    char *str_val;
    size_t str_len;
    struct jsonVal **arr_items;
    size_t arr_len;
    struct jsonField *obj_fields;
    size_t obj_len;
};

static void json_free(struct jsonVal *v) {
    if (!v) return;
    if (v->type == JSON_STR) {
        free(v->str_val);
    } else if (v->type == JSON_ARRAY) {
        for (size_t i = 0; i < v->arr_len; i++) json_free(v->arr_items[i]);
        free(v->arr_items);
    } else if (v->type == JSON_OBJECT) {
        for (size_t i = 0; i < v->obj_len; i++) {
            free(v->obj_fields[i].key);
            json_free(v->obj_fields[i].val);
        }
        free(v->obj_fields);
    }
    free(v);
}

static void skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') (*p)++;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static char *parse_json_string(const char **p, size_t *len_out) {
    if (**p != '"') return NULL;
    (*p)++;
    size_t cap = 64;
    size_t len = 0;
    char *out = (char *)malloc(cap);
    if (!out) return NULL;

    while (**p != '\0' && **p != '"') {
        unsigned char ch = (unsigned char)**p;
        (*p)++;
        if (ch == '\\') {
            char esc = **p;
            if (esc == '\0') {
                free(out);
                return NULL;
            }
            (*p)++;
            if (esc == '"' || esc == '\\' || esc == '/')
                ch = (unsigned char)esc;
            else if (esc == 'b')
                ch = '\b';
            else if (esc == 'f')
                ch = '\f';
            else if (esc == 'n')
                ch = '\n';
            else if (esc == 'r')
                ch = '\r';
            else if (esc == 't')
                ch = '\t';
            else if (esc == 'u') {
                int h0 = hex_nibble((*p)[0]);
                int h1 = h0 >= 0 ? hex_nibble((*p)[1]) : -1;
                int h2 = h1 >= 0 ? hex_nibble((*p)[2]) : -1;
                int h3 = h2 >= 0 ? hex_nibble((*p)[3]) : -1;
                if (h3 < 0) {
                    free(out);
                    return NULL;
                }
                (*p) += 4;
                ch = (unsigned char)((h2 << 4) | h3);
            } else {
                free(out);
                return NULL;
            }
        }
        if (len + 2 > cap) {
            cap *= 2;
            char *next = (char *)realloc(out, cap);
            if (!next) {
                free(out);
                return NULL;
            }
            out = next;
        }
        out[len++] = (char)ch;
    }
    if (**p != '"') {
        free(out);
        return NULL;
    }
    (*p)++;
    out[len] = '\0';
    if (len_out) *len_out = len;
    return out;
}

static struct jsonVal *parse_json_value(const char **p);

static struct jsonVal *parse_json_array(const char **p) {
    (*p)++; /* '[' */
    struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = JSON_ARRAY;
    skip_ws(p);
    if (**p == ']') {
        (*p)++;
        return v;
    }
    size_t cap = 8;
    v->arr_items = (struct jsonVal **)malloc(cap * sizeof(*v->arr_items));
    if (!v->arr_items) {
        free(v);
        return NULL;
    }
    for (;;) {
        skip_ws(p);
        struct jsonVal *item = parse_json_value(p);
        if (!item) {
            json_free(v);
            return NULL;
        }
        if (v->arr_len == cap) {
            cap *= 2;
            struct jsonVal **next =
                (struct jsonVal **)realloc(v->arr_items, cap * sizeof(*v->arr_items));
            if (!next) {
                json_free(item);
                json_free(v);
                return NULL;
            }
            v->arr_items = next;
        }
        v->arr_items[v->arr_len++] = item;
        skip_ws(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == ']') {
            (*p)++;
            return v;
        }
        json_free(v);
        return NULL;
    }
}

static struct jsonVal *parse_json_object(const char **p) {
    (*p)++; /* '{' */
    struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = JSON_OBJECT;
    skip_ws(p);
    if (**p == '}') {
        (*p)++;
        return v;
    }
    size_t cap = 8;
    v->obj_fields = (struct jsonField *)malloc(cap * sizeof(*v->obj_fields));
    if (!v->obj_fields) {
        free(v);
        return NULL;
    }
    for (;;) {
        skip_ws(p);
        char *key = parse_json_string(p, NULL);
        if (!key) {
            json_free(v);
            return NULL;
        }
        skip_ws(p);
        if (**p != ':') {
            free(key);
            json_free(v);
            return NULL;
        }
        (*p)++;
        skip_ws(p);
        struct jsonVal *fv = parse_json_value(p);
        if (!fv) {
            free(key);
            json_free(v);
            return NULL;
        }
        if (v->obj_len == cap) {
            cap *= 2;
            struct jsonField *next =
                (struct jsonField *)realloc(v->obj_fields, cap * sizeof(*v->obj_fields));
            if (!next) {
                free(key);
                json_free(fv);
                json_free(v);
                return NULL;
            }
            v->obj_fields = next;
        }
        v->obj_fields[v->obj_len].key = key;
        v->obj_fields[v->obj_len].val = fv;
        v->obj_len++;
        skip_ws(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == '}') {
            (*p)++;
            return v;
        }
        json_free(v);
        return NULL;
    }
}

static struct jsonVal *parse_json_value(const char **p) {
    skip_ws(p);
    char c = **p;
    if (c == '{') return parse_json_object(p);
    if (c == '[') return parse_json_array(p);
    if (c == '"') {
        size_t slen = 0;
        char *s = parse_json_string(p, &slen);
        if (!s) return NULL;
        struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
        if (!v) {
            free(s);
            return NULL;
        }
        v->type = JSON_STR;
        v->str_val = s;
        v->str_len = slen;
        return v;
    }
    if (strncmp(*p, "true", 4) == 0) {
        *p += 4;
        struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
        if (!v) return NULL;
        v->type = JSON_BOOL;
        v->bool_val = 1;
        return v;
    }
    if (strncmp(*p, "false", 5) == 0) {
        *p += 5;
        struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
        if (!v) return NULL;
        v->type = JSON_BOOL;
        v->bool_val = 0;
        return v;
    }
    if (strncmp(*p, "null", 4) == 0) {
        *p += 4;
        struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
        if (!v) return NULL;
        v->type = JSON_NULL;
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        char *endp = NULL;
        long long n = strtoll(*p, &endp, 10);
        if (!endp || endp == *p) return NULL;
        *p = endp;
        struct jsonVal *v = (struct jsonVal *)calloc(1, sizeof(*v));
        if (!v) return NULL;
        v->type = JSON_INT;
        v->int_val = (int64_t)n;
        return v;
    }
    return NULL;
}

static const struct jsonVal *obj_get(const struct jsonVal *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return NULL;
    for (size_t i = 0; i < obj->obj_len; i++) {
        if (strcmp(obj->obj_fields[i].key, key) == 0) return obj->obj_fields[i].val;
    }
    return NULL;
}

static const char *obj_get_str(const struct jsonVal *obj, const char *key) {
    const struct jsonVal *v = obj_get(obj, key);
    return (v && v->type == JSON_STR) ? v->str_val : NULL;
}

static int obj_get_int(const struct jsonVal *obj, const char *key, int64_t *out) {
    const struct jsonVal *v = obj_get(obj, key);
    if (!v || v->type != JSON_INT) return -1;
    *out = v->int_val;
    return 0;
}

static int obj_get_bool(const struct jsonVal *obj, const char *key, int default_val) {
    const struct jsonVal *v = obj_get(obj, key);
    if (!v || v->type != JSON_BOOL) return default_val;
    return v->bool_val;
}

/* --------------------------------------------------------------------------
 * Hex, errno name, and JSON output helpers
 * -------------------------------------------------------------------------- */

static const char *errno_to_name(int e) {
    if (e == 0) return NULL;
    switch (e) {
    case ENOENT: return "ENOENT";
    case EIO: return "EIO";
    case EBADF: return "EBADF";
    case EAGAIN: return "EWOULDBLOCK";
    case ENOMEM: return "ENOMEM";
    case EACCES: return "EACCES";
    case EFAULT: return "EFAULT";
    case EBUSY: return "EBUSY";
    case EEXIST: return "EEXIST";
    case EXDEV: return "EXDEV";
    case ENOTDIR: return "ENOTDIR";
    case EISDIR: return "EISDIR";
    case EINVAL: return "EINVAL";
    case EMFILE: return "EMFILE";
    case ENOSPC: return "ENOSPC";
    case ESPIPE: return "ESPIPE";
    case EROFS: return "EROFS";
    case EPIPE: return "EPIPE";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case ENOTEMPTY: return "ENOTEMPTY";
    case ELOOP: return "ELOOP";
    default: return "EOTHER";
    }
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p == '"')
            fputs("\\\"", stdout);
        else if (*p == '\\')
            fputs("\\\\", stdout);
        else if (*p == '\n')
            fputs("\\n", stdout);
        else if (*p == '\r')
            fputs("\\r", stdout);
        else if (*p == '\t')
            fputs("\\t", stdout);
        else if (*p < 0x20)
            printf("\\u%04x", (unsigned int)*p);
        else
            putchar((int)*p);
    }
    putchar('"');
}

static void print_hex_bytes(const uint8_t *buf, size_t len) {
    static const char digits[] = "0123456789abcdef";
    putchar('"');
    for (size_t i = 0; i < len; i++) {
        putchar(digits[(buf[i] >> 4) & 0x0f]);
        putchar(digits[buf[i] & 0x0f]);
    }
    putchar('"');
}

static int decode_hex(const char *hex, uint8_t **out_buf, size_t *out_len) {
    if (!hex) return -1;
    size_t hlen = strlen(hex);
    if ((hlen % 2) != 0) return -1;
    size_t blen = hlen / 2;
    uint8_t *buf = (uint8_t *)malloc(blen > 0 ? blen : 1);
    if (!buf) return -1;
    for (size_t i = 0; i < blen; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return -1;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = blen;
    return 0;
}

static void print_reply_prefix(int64_t ret, int err) {
    const char *ename = errno_to_name(err);
    printf("{\"ret\":%lld,\"errno\":%d,\"err_name\":", (long long)ret, err);
    if (ename)
        print_json_escaped(ename);
    else
        fputs("null", stdout);
}

static void print_simple_reply(int64_t ret, int err) {
    print_reply_prefix(ret, err);
    fputs("}\n", stdout);
    fflush(stdout);
}

static void print_stat_reply(int rc, int err, const struct stat *st) {
    print_reply_prefix(rc, err);
    if (rc == 0) {
        printf(",\"stat\":{\"ino\":%llu,\"is_dir\":%s,\"nlink\":%u,\"size\":%llu}",
               (unsigned long long)st->st_ino, S_ISDIR(st->st_mode) ? "true" : "false",
               (unsigned int)st->st_nlink, (unsigned long long)st->st_size);
    }
    fputs("}\n", stdout);
    fflush(stdout);
}

/* --------------------------------------------------------------------------
 * Handle tables & helpers
 * -------------------------------------------------------------------------- */

struct workerState {
    int fds[WORKER_MAX_HANDLES];
    uint32_t next_fd_handle;
    FILE *fps[WORKER_MAX_HANDLES];
    uint32_t next_fp_handle;
};

static struct workerState worker_state;

static void worker_init(void) {
    for (int i = 0; i < WORKER_MAX_HANDLES; i++) {
        worker_state.fds[i] = -1;
        worker_state.fps[i] = NULL;
    }
    worker_state.next_fd_handle = 1;
    worker_state.next_fp_handle = 1;
}

static int lookup_fd(int64_t handle) {
    if (handle <= 0 || handle >= WORKER_MAX_HANDLES) return -1;
    return worker_state.fds[handle];
}

static FILE *lookup_fp(int64_t handle) {
    if (handle <= 0 || handle >= WORKER_MAX_HANDLES) return NULL;
    return worker_state.fps[handle];
}

static uint32_t alloc_fd_handle(int fd) {
    if (worker_state.next_fd_handle >= WORKER_MAX_HANDLES) return 0;
    uint32_t h = worker_state.next_fd_handle++;
    worker_state.fds[h] = fd;
    return h;
}

static uint32_t alloc_fp_handle(FILE *fp) {
    if (worker_state.next_fp_handle >= WORKER_MAX_HANDLES) return 0;
    uint32_t h = worker_state.next_fp_handle++;
    worker_state.fps[h] = fp;
    return h;
}

static int parse_open_flags_array(const struct jsonVal *arr) {
    if (!arr || arr->type != JSON_ARRAY) return O_RDONLY;
    int acc = -1;
    int flags = 0;
    for (size_t i = 0; i < arr->arr_len; i++) {
        const struct jsonVal *it = arr->arr_items[i];
        if (!it || it->type != JSON_STR) continue;
        const char *s = it->str_val;
        if (strcmp(s, "rdonly") == 0)
            acc = O_RDONLY;
        else if (strcmp(s, "wronly") == 0)
            acc = O_WRONLY;
        else if (strcmp(s, "rdwr") == 0)
            acc = O_RDWR;
        else if (strcmp(s, "creat") == 0)
            flags |= O_CREAT;
        else if (strcmp(s, "excl") == 0)
            flags |= O_EXCL;
        else if (strcmp(s, "trunc") == 0)
            flags |= O_TRUNC;
        else if (strcmp(s, "append") == 0)
            flags |= O_APPEND;
#ifdef O_DIRECTORY
        else if (strcmp(s, "directory") == 0)
            flags |= O_DIRECTORY;
#endif
    }
    if (acc < 0) acc = O_RDONLY;
    return acc | flags;
}

static int parse_whence(const struct jsonVal *obj, int *out) {
    const struct jsonVal *v = obj_get(obj, "whence");
    if (!v) return -1;
    if (v->type == JSON_STR) {
        if (strcmp(v->str_val, "set") == 0) {
            *out = SEEK_SET;
            return 0;
        }
        if (strcmp(v->str_val, "cur") == 0) {
            *out = SEEK_CUR;
            return 0;
        }
        if (strcmp(v->str_val, "end") == 0) {
            *out = SEEK_END;
            return 0;
        }
        return -1;
    }
    if (v->type == JSON_INT) {
        if (v->int_val == 0) {
            *out = SEEK_SET;
            return 0;
        }
        if (v->int_val == 1) {
            *out = SEEK_CUR;
            return 0;
        }
        if (v->int_val == 2) {
            *out = SEEK_END;
            return 0;
        }
    }
    return -1;
}

struct dirEntrySort {
    char name[NAME_MAX + 1];
    uint64_t ino;
    int is_dir;
};

static int cmp_dir_entries(const void *a, const void *b) {
    const struct dirEntrySort *da = (const struct dirEntrySort *)a;
    const struct dirEntrySort *db = (const struct dirEntrySort *)b;
    return strcmp(da->name, db->name);
}

/* --------------------------------------------------------------------------
 * Command dispatcher
 * -------------------------------------------------------------------------- */

static int handle_command(const struct jsonVal *cmd) {
    const char *op = obj_get_str(cmd, "op");
    if (!op) {
        print_simple_reply(-1, EINVAL);
        return 0;
    }

    if (strcmp(op, "quit") == 0) {
        print_simple_reply(0, 0);
        return 1;
    }

    if (strcmp(op, "open") == 0) {
        const char *path = obj_get_str(cmd, "path");
        int flags = parse_open_flags_array(obj_get(cmd, "flags"));
        int64_t mode_v = 0644;
        (void)obj_get_int(cmd, "mode", &mode_v);
        errno = 0;
        int fd = open(path ? path : "", flags, (mode_t)mode_v);
        if (fd < 0) {
            print_simple_reply(-1, errno);
            return 0;
        }
        uint32_t h = alloc_fd_handle(fd);
        if (h == 0) {
            close(fd);
            print_simple_reply(-1, EMFILE);
            return 0;
        }
        print_reply_prefix(0, 0);
        printf(",\"handle\":%u}\n", h);
        fflush(stdout);
        return 0;
    }

    if (strcmp(op, "close") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        int fd = lookup_fd(h);
        errno = 0;
        int rc = close(fd);
        int err = (rc < 0) ? errno : 0;
        if (rc == 0 && h > 0 && h < WORKER_MAX_HANDLES) {
            worker_state.fds[h] = -1;
        }
        print_simple_reply(rc, err);
        return 0;
    }

    if (strcmp(op, "dup") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        int fd = lookup_fd(h);
        errno = 0;
        int newfd = dup(fd);
        if (newfd < 0) {
            print_simple_reply(-1, errno);
            return 0;
        }
        uint32_t nh = alloc_fd_handle(newfd);
        if (nh == 0) {
            close(newfd);
            print_simple_reply(-1, EMFILE);
            return 0;
        }
        print_reply_prefix(0, 0);
        printf(",\"handle\":%u}\n", nh);
        fflush(stdout);
        return 0;
    }

    if (strcmp(op, "dup2") == 0) {
        int64_t old_h = -1;
        int64_t new_h = -1;
        (void)obj_get_int(cmd, "old_handle", &old_h);
        (void)obj_get_int(cmd, "new_handle", &new_h);
        int old_fd = lookup_fd(old_h);
        int new_fd = lookup_fd(new_h);
        int temp_opened = 0;
        if (new_fd < 0) {
            new_fd = open("/dev/null", O_RDONLY);
            if (new_fd < 0) {
                print_simple_reply(-1, errno);
                return 0;
            }
            temp_opened = 1;
        }
        errno = 0;
        int rc = dup2(old_fd, new_fd);
        int err = (rc < 0) ? errno : 0;
        if (rc < 0) {
            if (temp_opened) close(new_fd);
            print_simple_reply(-1, err);
            return 0;
        }
        uint32_t out_h = 0;
        if (new_h > 0 && new_h < WORKER_MAX_HANDLES) {
            worker_state.fds[new_h] = rc;
            out_h = (uint32_t)new_h;
            if ((uint32_t)new_h >= worker_state.next_fd_handle) {
                worker_state.next_fd_handle = (uint32_t)new_h + 1;
            }
        } else {
            out_h = alloc_fd_handle(rc);
        }
        print_reply_prefix(0, 0);
        printf(",\"handle\":%u}\n", out_h);
        fflush(stdout);
        return 0;
    }

    if (strcmp(op, "read") == 0 || strcmp(op, "pread") == 0) {
        int is_pread = (strcmp(op, "pread") == 0);
        int64_t h = -1;
        int64_t len = 0;
        int64_t off = 0;
        (void)obj_get_int(cmd, "handle", &h);
        (void)obj_get_int(cmd, "len", &len);
        if (is_pread) (void)obj_get_int(cmd, "offset", &off);
        if (len < 0) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        int fd = lookup_fd(h);
        uint8_t *buf = (uint8_t *)malloc(len > 0 ? (size_t)len : 1);
        if (!buf) {
            print_simple_reply(-1, ENOMEM);
            return 0;
        }
        errno = 0;
        ssize_t n = is_pread ? pread(fd, buf, (size_t)len, (off_t)off) : read(fd, buf, (size_t)len);
        int err = (n < 0) ? errno : 0;
        print_reply_prefix((int64_t)n, err);
        if (n >= 0) {
            fputs(",\"data_hex\":", stdout);
            print_hex_bytes(buf, (size_t)n);
        }
        fputs("}\n", stdout);
        fflush(stdout);
        free(buf);
        return 0;
    }

    if (strcmp(op, "write") == 0 || strcmp(op, "pwrite") == 0) {
        int is_pwrite = (strcmp(op, "pwrite") == 0);
        int64_t h = -1;
        int64_t off = 0;
        (void)obj_get_int(cmd, "handle", &h);
        if (is_pwrite) (void)obj_get_int(cmd, "offset", &off);
        uint8_t *buf = NULL;
        size_t blen = 0;
        if (decode_hex(obj_get_str(cmd, "data_hex"), &buf, &blen) != 0) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        int fd = lookup_fd(h);
        errno = 0;
        ssize_t n = is_pwrite ? pwrite(fd, buf, blen, (off_t)off) : write(fd, buf, blen);
        int err = (n < 0) ? errno : 0;
        free(buf);
        print_simple_reply((int64_t)n, err);
        return 0;
    }

    if (strcmp(op, "writev") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        const struct jsonVal *chunks = obj_get(cmd, "chunks_hex");
        if (!chunks || chunks->type != JSON_ARRAY) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        size_t cnt = chunks->arr_len;
        struct iovec *iov = (struct iovec *)calloc(cnt > 0 ? cnt : 1, sizeof(*iov));
        if (!iov) {
            print_simple_reply(-1, ENOMEM);
            return 0;
        }
        int bad = 0;
        for (size_t i = 0; i < cnt; i++) {
            const struct jsonVal *it = chunks->arr_items[i];
            uint8_t *b = NULL;
            size_t bl = 0;
            if (!it || it->type != JSON_STR || decode_hex(it->str_val, &b, &bl) != 0) {
                bad = 1;
                break;
            }
            iov[i].iov_base = b;
            iov[i].iov_len = bl;
        }
        if (bad) {
            for (size_t i = 0; i < cnt; i++) free(iov[i].iov_base);
            free(iov);
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        int fd = lookup_fd(h);
        errno = 0;
        ssize_t n = writev(fd, iov, (int)cnt);
        int err = (n < 0) ? errno : 0;
        for (size_t i = 0; i < cnt; i++) free(iov[i].iov_base);
        free(iov);
        print_simple_reply((int64_t)n, err);
        return 0;
    }

    if (strcmp(op, "lseek") == 0) {
        int64_t h = -1;
        int64_t off = 0;
        int whence = SEEK_SET;
        (void)obj_get_int(cmd, "handle", &h);
        (void)obj_get_int(cmd, "offset", &off);
        if (parse_whence(cmd, &whence) != 0) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        int fd = lookup_fd(h);
        errno = 0;
        off_t pos = lseek(fd, (off_t)off, whence);
        int err = (pos == (off_t)-1) ? errno : 0;
        print_simple_reply((int64_t)pos, err);
        return 0;
    }

    if (strcmp(op, "truncate") == 0) {
        const char *path = obj_get_str(cmd, "path");
        int64_t len = 0;
        (void)obj_get_int(cmd, "len", &len);
        errno = 0;
        int rc = truncate(path ? path : "", (off_t)len);
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "ftruncate") == 0) {
        int64_t h = -1;
        int64_t len = 0;
        (void)obj_get_int(cmd, "handle", &h);
        (void)obj_get_int(cmd, "len", &len);
        errno = 0;
        int rc = ftruncate(lookup_fd(h), (off_t)len);
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "fsync") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        errno = 0;
        int rc = fsync(lookup_fd(h));
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "fdatasync") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        errno = 0;
        int rc = fdatasync(lookup_fd(h));
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "rename") == 0) {
        const char *old_p = obj_get_str(cmd, "old_path");
        const char *new_p = obj_get_str(cmd, "new_path");
        errno = 0;
        int rc = rename(old_p ? old_p : "", new_p ? new_p : "");
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "unlink") == 0) {
        const char *path = obj_get_str(cmd, "path");
        errno = 0;
        int rc = unlink(path ? path : "");
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "mkdir") == 0) {
        const char *path = obj_get_str(cmd, "path");
        int64_t mode_v = 0755;
        (void)obj_get_int(cmd, "mode", &mode_v);
        errno = 0;
        int rc = mkdir(path ? path : "", (mode_t)mode_v);
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "rmdir") == 0) {
        const char *path = obj_get_str(cmd, "path");
        errno = 0;
        int rc = rmdir(path ? path : "");
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "access") == 0) {
        const char *path = obj_get_str(cmd, "path");
        int64_t mode_v = 0;
        (void)obj_get_int(cmd, "mode", &mode_v);
        int amode = F_OK;
        if (mode_v & 1) amode |= X_OK;
        if (mode_v & 2) amode |= W_OK;
        if (mode_v & 4) amode |= R_OK;
        errno = 0;
        int rc = access(path ? path : "", amode);
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "stat") == 0 || strcmp(op, "lstat") == 0) {
        const char *path = obj_get_str(cmd, "path");
        struct stat st;
        errno = 0;
        int rc = (strcmp(op, "lstat") == 0) ? lstat(path ? path : "", &st)
                                            : stat(path ? path : "", &st);
        print_stat_reply(rc, (rc < 0) ? errno : 0, &st);
        return 0;
    }

    if (strcmp(op, "fstat") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        struct stat st;
        errno = 0;
        int rc = fstat(lookup_fd(h), &st);
        print_stat_reply(rc, (rc < 0) ? errno : 0, &st);
        return 0;
    }

    if (strcmp(op, "readdir") == 0) {
        const char *path = obj_get_str(cmd, "path");
        const char *p = path ? path : "";
        errno = 0;
        DIR *dp = opendir(p);
        if (!dp) {
            print_simple_reply(-1, errno);
            return 0;
        }
        size_t cap = 16;
        size_t cnt = 0;
        struct dirEntrySort *arr = (struct dirEntrySort *)malloc(cap * sizeof(*arr));
        if (!arr) {
            closedir(dp);
            print_simple_reply(-1, ENOMEM);
            return 0;
        }
        int err = 0;
        for (;;) {
            errno = 0;
            struct dirent *de = readdir(dp);
            if (!de) {
                err = errno;
                break;
            }
            if (cnt == cap) {
                cap *= 2;
                struct dirEntrySort *next =
                    (struct dirEntrySort *)realloc(arr, cap * sizeof(*arr));
                if (!next) {
                    err = ENOMEM;
                    break;
                }
                arr = next;
            }
            snprintf(arr[cnt].name, sizeof(arr[cnt].name), "%s", de->d_name);
            arr[cnt].ino = (uint64_t)de->d_ino;
            if (de->d_type == DT_DIR) {
                arr[cnt].is_dir = 1;
            } else if (de->d_type == DT_REG) {
                arr[cnt].is_dir = 0;
            } else {
                char child[PATH_MAX];
                int cn = snprintf(child, sizeof(child), "%s/%s", p, de->d_name);
                struct stat cst;
                if (cn > 0 && (size_t)cn < sizeof(child) && lstat(child, &cst) == 0) {
                    arr[cnt].is_dir = S_ISDIR(cst.st_mode) ? 1 : 0;
                } else {
                    arr[cnt].is_dir = 0;
                }
            }
            cnt++;
        }
        closedir(dp);
        if (err != 0) {
            free(arr);
            print_simple_reply(-1, err);
            return 0;
        }
        qsort(arr, cnt, sizeof(*arr), cmp_dir_entries);
        print_reply_prefix((int64_t)cnt, 0);
        fputs(",\"entries\":[", stdout);
        for (size_t i = 0; i < cnt; i++) {
            if (i > 0) putchar(',');
            fputs("{\"name\":", stdout);
            print_json_escaped(arr[i].name);
            printf(",\"ino\":%llu,\"is_dir\":%s}", (unsigned long long)arr[i].ino,
                   arr[i].is_dir ? "true" : "false");
        }
        fputs("]}\n", stdout);
        fflush(stdout);
        free(arr);
        return 0;
    }

    if (strcmp(op, "flock") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        const char *lock_s = obj_get_str(cmd, "lock");
        int nb = obj_get_bool(cmd, "nonblock", 1);
        int lflags = 0;
        if (!lock_s) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        if (strcmp(lock_s, "sh") == 0)
            lflags = LOCK_SH;
        else if (strcmp(lock_s, "ex") == 0)
            lflags = LOCK_EX;
        else if (strcmp(lock_s, "un") == 0)
            lflags = LOCK_UN;
        else {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        if (nb) lflags |= LOCK_NB;
        errno = 0;
        int rc = flock(lookup_fd(h), lflags);
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "chdir") == 0) {
        const char *path = obj_get_str(cmd, "path");
        errno = 0;
        int rc = chdir(path ? path : "");
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "fchdir") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        errno = 0;
        int rc = fchdir(lookup_fd(h));
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "getcwd") == 0) {
        char buf[PATH_MAX];
        errno = 0;
        char *res = getcwd(buf, sizeof(buf));
        int err = (res == NULL) ? errno : 0;
        print_reply_prefix(res != NULL ? 0 : -1, err);
        if (res != NULL) {
            fputs(",\"data_hex\":", stdout);
            print_hex_bytes((const uint8_t *)res, strlen(res));
        }
        fputs("}\n", stdout);
        fflush(stdout);
        return 0;
    }

    if (strcmp(op, "fopen") == 0) {
        const char *path = obj_get_str(cmd, "path");
        const char *mode = obj_get_str(cmd, "mode");
        errno = 0;
        FILE *fp = fopen(path ? path : "", mode ? mode : "r");
        if (!fp) {
            print_simple_reply(-1, errno);
            return 0;
        }
        uint32_t h = alloc_fp_handle(fp);
        if (h == 0) {
            fclose(fp);
            print_simple_reply(-1, EMFILE);
            return 0;
        }
        print_reply_prefix(0, 0);
        printf(",\"handle\":%u}\n", h);
        fflush(stdout);
        return 0;
    }

    if (strcmp(op, "fdopen") == 0) {
        int64_t fdh = -1;
        (void)obj_get_int(cmd, "fd_handle", &fdh);
        const char *mode = obj_get_str(cmd, "mode");
        int fd = lookup_fd(fdh);
        errno = 0;
        FILE *fp = fdopen(fd, mode ? mode : "r");
        if (!fp) {
            print_simple_reply(-1, errno);
            return 0;
        }
        if (fdh > 0 && fdh < WORKER_MAX_HANDLES) {
            worker_state.fds[fdh] = -1;
        }
        uint32_t h = alloc_fp_handle(fp);
        if (h == 0) {
            fclose(fp);
            print_simple_reply(-1, EMFILE);
            return 0;
        }
        print_reply_prefix(0, 0);
        printf(",\"handle\":%u}\n", h);
        fflush(stdout);
        return 0;
    }

    if (strcmp(op, "fwrite") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        uint8_t *buf = NULL;
        size_t blen = 0;
        if (decode_hex(obj_get_str(cmd, "data_hex"), &buf, &blen) != 0) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        clearerr(fp);
        errno = 0;
        size_t n = fwrite(buf, 1, blen, fp);
        int err = errno;
        int failed = (n < blen && ferror(fp));
        free(buf);
        if (failed) {
            print_simple_reply(-1, err ? err : EIO);
        } else {
            print_simple_reply((int64_t)n, 0);
        }
        return 0;
    }

    if (strcmp(op, "fread") == 0) {
        int64_t h = -1;
        int64_t len = 0;
        (void)obj_get_int(cmd, "handle", &h);
        (void)obj_get_int(cmd, "len", &len);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        if (len < 0) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        uint8_t *buf = (uint8_t *)malloc(len > 0 ? (size_t)len : 1);
        if (!buf) {
            print_simple_reply(-1, ENOMEM);
            return 0;
        }
        clearerr(fp);
        errno = 0;
        size_t n = fread(buf, 1, (size_t)len, fp);
        int err = errno;
        if (n == 0 && ferror(fp)) {
            free(buf);
            print_simple_reply(-1, err ? err : EIO);
            return 0;
        }
        print_reply_prefix((int64_t)n, 0);
        fputs(",\"data_hex\":", stdout);
        print_hex_bytes(buf, n);
        fputs("}\n", stdout);
        fflush(stdout);
        free(buf);
        return 0;
    }

    if (strcmp(op, "fseeko") == 0) {
        int64_t h = -1;
        int64_t off = 0;
        int whence = SEEK_SET;
        (void)obj_get_int(cmd, "handle", &h);
        (void)obj_get_int(cmd, "offset", &off);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        if (parse_whence(cmd, &whence) != 0) {
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        errno = 0;
        int rc = fseeko(fp, (off_t)off, whence);
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "ftello") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        errno = 0;
        off_t pos = ftello(fp);
        print_simple_reply((int64_t)pos, (pos == (off_t)-1) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "rewind") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        rewind(fp);
        print_simple_reply(0, 0);
        return 0;
    }

    if (strcmp(op, "fflush") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        errno = 0;
        int rc = fflush(fp);
        print_simple_reply(rc == 0 ? 0 : -1, rc == 0 ? 0 : errno);
        return 0;
    }

    if (strcmp(op, "fclose") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        errno = 0;
        int rc = fclose(fp);
        worker_state.fps[h] = NULL;
        print_simple_reply(rc == 0 ? 0 : -1, rc == 0 ? 0 : errno);
        return 0;
    }

    if (strcmp(op, "stdio_fsync") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        errno = 0;
        int rc = fsync(fileno(fp));
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "stdio_fdatasync") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        errno = 0;
        int rc = fdatasync(fileno(fp));
        print_simple_reply(rc, (rc < 0) ? errno : 0);
        return 0;
    }

    if (strcmp(op, "stdio_fstat") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        FILE *fp = lookup_fp(h);
        if (!fp) {
            print_simple_reply(-1, EBADF);
            return 0;
        }
        struct stat st;
        errno = 0;
        int rc = fstat(fileno(fp), &st);
        print_stat_reply(rc, (rc < 0) ? errno : 0, &st);
        return 0;
    }

    if (strcmp(op, "fork_child_close") == 0) {
        int64_t h = -1;
        (void)obj_get_int(cmd, "handle", &h);
        int fd = lookup_fd(h);
        fflush(stdout);
        fflush(stderr);
        pid_t pid = fork();
        if (pid < 0) {
            print_simple_reply(-1, errno);
            return 0;
        }
        if (pid == 0) {
            int r = close(fd);
            int e = (r < 0) ? errno : 0;
            _exit(r == 0 ? 0 : (e > 0 && e < 126 ? e : 1));
        }
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                print_simple_reply(-1, errno);
                return 0;
            }
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            print_simple_reply(0, 0);
        } else {
            int code = WIFEXITED(status) ? WEXITSTATUS(status) : EIO;
            print_simple_reply(-1, code);
        }
        return 0;
    }

    if (strcmp(op, "fork_child_write_and_fsync") == 0) {
        const char *path = obj_get_str(cmd, "path");
        const char *rename_to = obj_get_str(cmd, "rename_to");
        int use_stdio = obj_get_bool(cmd, "use_stdio", 0);
        uint8_t *buf = NULL;
        size_t blen = 0;
        if (!path || decode_hex(obj_get_str(cmd, "data_hex"), &buf, &blen) != 0) {
            free(buf);
            print_simple_reply(-1, EINVAL);
            return 0;
        }
        fflush(stdout);
        fflush(stderr);
        pid_t pid = fork();
        if (pid < 0) {
            int e = errno;
            free(buf);
            print_simple_reply(-1, e);
            return 0;
        }
        if (pid == 0) {
            int err = 0;
            if (use_stdio) {
                FILE *fp = fopen(path, "wb");
                if (!fp) {
                    err = errno;
                } else {
                    if (blen > 0 && fwrite(buf, 1, blen, fp) != blen) err = errno ? errno : EIO;
                    if (!err && fflush(fp) != 0) err = errno ? errno : EIO;
                    if (!err && fsync(fileno(fp)) != 0) err = errno ? errno : EIO;
                    if (fclose(fp) != 0 && !err) err = errno ? errno : EIO;
                }
            } else {
                int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd < 0) {
                    err = errno;
                } else {
                    size_t done = 0;
                    while (done < blen) {
                        ssize_t w = write(fd, buf + done, blen - done);
                        if (w < 0) {
                            if (errno == EINTR) continue;
                            err = errno;
                            break;
                        }
                        done += (size_t)w;
                    }
                    if (!err && fsync(fd) != 0) err = errno ? errno : EIO;
                    if (close(fd) != 0 && !err) err = errno ? errno : EIO;
                }
            }

            if (!err && rename_to && rename_to[0] != '\0') {
                if (rename(path, rename_to) != 0) {
                    err = errno ? errno : EIO;
                } else {
                    char dir_buf[PATH_MAX];
                    const char *slash = strrchr(rename_to, '/');
                    if (!slash) {
                        snprintf(dir_buf, sizeof(dir_buf), ".");
                    } else if (slash == rename_to) {
                        snprintf(dir_buf, sizeof(dir_buf), "/");
                    } else {
                        size_t dlen = (size_t)(slash - rename_to);
                        if (dlen >= sizeof(dir_buf)) dlen = sizeof(dir_buf) - 1;
                        memcpy(dir_buf, rename_to, dlen);
                        dir_buf[dlen] = '\0';
                    }
                    int dfd = open(dir_buf, O_RDONLY);
                    if (dfd < 0) {
                        err = errno ? errno : EIO;
                    } else {
                        if (fsync(dfd) != 0) err = errno ? errno : EIO;
                        close(dfd);
                    }
                }
            }
            _exit(err == 0 ? 0 : (err > 0 && err < 126 ? err : 1));
        }

        free(buf);
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                print_simple_reply(-1, errno);
                return 0;
            }
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            print_simple_reply(0, 0);
        } else {
            int code = WIFEXITED(status) ? WEXITSTATUS(status) : EIO;
            print_simple_reply(-1, code);
        }
        return 0;
    }

    print_simple_reply(-1, EINVAL);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <root_dir>\n", argv[0]);
        return 2;
    }
    if (chdir(argv[1]) != 0) {
        fprintf(stderr, "conformance_worker: chdir(%s) failed: %s\n", argv[1], strerror(errno));
        return 2;
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    worker_init();

    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    while ((nread = getline(&line, &cap, stdin)) >= 0) {
        const char *p = line;
        skip_ws(&p);
        if (*p == '\0') continue;
        struct jsonVal *cmd = parse_json_value(&p);
        if (!cmd || cmd->type != JSON_OBJECT) {
            json_free(cmd);
            print_simple_reply(-1, EINVAL);
            continue;
        }
        int should_quit = handle_command(cmd);
        json_free(cmd);
        if (should_quit) break;
    }
    free(line);
    return 0;
}
