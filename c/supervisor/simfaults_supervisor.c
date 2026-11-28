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
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SUPERVISOR_POLL_MS 10ULL
#define SUPERVISOR_SHUTDOWN_GRACE_TICKS 50
#define SUPERVISOR_CTRL_TIMEOUT_MS 30000

struct supDirective {
    SimfaultsSupCmd cmd;
    bool executed;
};

struct supervisorState {
    const char *node_id;
    const char *events_file;
    const char *cfg_path;
    const char *live_file;
    const char *child_preload;
    bool has_child_preload;
    const char *trace_file;
    const char *simdisk_dir;
    const char *simdisk_addr;
    const char *simdisk_scratch_dir;
    bool has_simdisk_ctrl;
    struct sockaddr_in simdisk_ctrl_addr;
    int64_t origin_ns;
    uint64_t auto_restart_ms;
    uint64_t stop_after_ms;
    char **child_argv;

    int events_fd;
    pid_t child_pid;
    uint32_t cur_boot_id;
    bool pending_restart;
    uint64_t restart_at_ms;

    struct supDirective *directives;
    size_t dir_len;
    size_t dir_cap;

    off_t live_offset;
    char live_partial[1024];
    size_t live_partial_len;
};

static volatile sig_atomic_t stop_requested = 0;

static void supervisor_handle_signal(int sig) {
    (void)sig;
    stop_requested = 1;
}

static int64_t mono_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static uint64_t elapsed_us_from(int64_t origin_ns) {
    int64_t now = mono_now_ns();
    if (now <= origin_ns) return 0;
    return (uint64_t)(now - origin_ns) / 1000ULL;
}

static uint64_t elapsed_ms_from(int64_t origin_ns) {
    return elapsed_us_from(origin_ns) / 1000ULL;
}

static void sleep_ms(uint64_t ms) {
    if (ms == 0) return;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000ULL);
    req.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    (void)nanosleep(&req, NULL);
}

static int parse_ipv4_port(const char *spec, struct sockaddr_in *out) {
    if (!spec || spec[0] == '\0') return -1;
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec || colon[1] == '\0') return -1;

    size_t host_len = (size_t)(colon - spec);
    if (host_len >= 64) return -1;
    char host[64];
    memcpy(host, spec, host_len);
    host[host_len] = '\0';

    uint64_t port = 0;
    if (!simfaults_parse_u64_strict(colon + 1, &port) || port == 0 || port > 65535) return -1;

    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    if (strcmp(host, "localhost") == 0) {
        if (inet_pton(AF_INET, "127.0.0.1", &out->sin_addr) != 1) return -1;
    } else {
        if (inet_pton(AF_INET, host, &out->sin_addr) != 1) return -1;
    }
    return 0;
}

static size_t json_escape_str(const char *src, char *dst, size_t cap) {
    if (cap == 0) return 0;
    size_t pos = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p != '\0'; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else if (c < 0x20) {
            if (pos + 6 >= cap) break;
            int n = snprintf(dst + pos, cap - pos, "\\u%04x", (unsigned int)c);
            if (n < 0 || pos + (size_t)n >= cap) break;
            pos += (size_t)n;
        } else {
            if (pos + 1 >= cap) break;
            dst[pos++] = (char)c;
        }
    }
    dst[pos] = '\0';
    return pos;
}

static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void emit_supervisor_event(const struct supervisorState *st,
                                  uint64_t t_us,
                                  uint32_t boot_id,
                                  const char *event_name,
                                  uint32_t pid,
                                  bool expected,
                                  bool has_exit_code,
                                  int32_t exit_code,
                                  bool has_signal,
                                  int32_t sig_num,
                                  bool has_crash_id,
                                  uint32_t crash_id) {
    char esc_node[256];
    json_escape_str(st->node_id, esc_node, sizeof(esc_node));

    char buf[1024];
    int pos = snprintf(buf, sizeof(buf),
                       "{\"t_us\":%" PRIu64 ",\"node_id\":\"%s\",\"boot_id\":%" PRIu32
                       ",\"event\":\"%s\",\"pid\":%" PRIu32 ",\"expected\":%s",
                       t_us, esc_node, boot_id, event_name, pid, expected ? "true" : "false");
    if (pos < 0 || (size_t)pos >= sizeof(buf)) return;

    if (has_exit_code) {
        int n = snprintf(buf + pos, sizeof(buf) - (size_t)pos, ",\"exit_code\":%" PRId32, exit_code);
        if (n < 0 || (size_t)(pos + n) >= sizeof(buf)) return;
        pos += n;
    }
    if (has_signal) {
        int n = snprintf(buf + pos, sizeof(buf) - (size_t)pos, ",\"signal\":%" PRId32, sig_num);
        if (n < 0 || (size_t)(pos + n) >= sizeof(buf)) return;
        pos += n;
    }
    if (has_crash_id) {
        int n = snprintf(buf + pos, sizeof(buf) - (size_t)pos, ",\"crash_id\":%" PRIu32, crash_id);
        if (n < 0 || (size_t)(pos + n) >= sizeof(buf)) return;
        pos += n;
    }

    if ((size_t)pos + 2 >= sizeof(buf)) return;
    buf[pos++] = '}';
    buf[pos++] = '\n';

    if (write_all_fd(st->events_fd, buf, (size_t)pos) != 0) {
        fprintf(stderr, "simfaults_supervisor: failed to write events file: %s\n", strerror(errno));
    }
}

static const char *skip_json_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

static int parse_fence_crash_resp(const char *line, bool *has_crash_id, uint32_t *crash_id_out) {
    *has_crash_id = false;
    *crash_id_out = 0;

    const char *ok_key = strstr(line, "\"ok\"");
    if (!ok_key) return -1;
    const char *p = skip_json_ws(ok_key + 4);
    if (*p != ':') return -1;
    p = skip_json_ws(p + 1);
    if (strncmp(p, "true", 4) != 0) return -1;
    char after_ok = p[4];
    if (after_ok != ',' && after_ok != '}' && after_ok != ' ' && after_ok != '\t' &&
        after_ok != '\r' && after_ok != '\n' && after_ok != '\0') {
        return -1;
    }

    const char *cid_key = strstr(line, "\"crash_id\"");
    if (cid_key) {
        const char *q = skip_json_ws(cid_key + 10);
        if (*q == ':') {
            q = skip_json_ws(q + 1);
            if (strncmp(q, "null", 4) != 0 && *q >= '0' && *q <= '9') {
                errno = 0;
                char *end = NULL;
                unsigned long long val = strtoull(q, &end, 10);
                if (errno == 0 && end != q && val <= UINT32_MAX) {
                    *crash_id_out = (uint32_t)val;
                    *has_crash_id = true;
                }
            }
        }
    }
    return 0;
}

static int simdisk_fence_crash(const struct supervisorState *st,
                               uint32_t boot_id,
                               bool *has_crash_id,
                               uint32_t *crash_id_out) {
    *has_crash_id = false;
    *crash_id_out = 0;
    if (!st->has_simdisk_ctrl) return 0;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "simfaults_supervisor: socket() for simdisk ctrl failed: %s\n", strerror(errno));
        return -1;
    }

    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    while (connect(fd, (const struct sockaddr *)&st->simdisk_ctrl_addr, sizeof(st->simdisk_ctrl_addr)) != 0) {
        if (errno == EINTR) continue;
        fprintf(stderr, "simfaults_supervisor: connect() to simdisk ctrl failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    char esc_node[256];
    json_escape_str(st->node_id, esc_node, sizeof(esc_node));

    char req[512];
    int req_len = snprintf(req, sizeof(req),
                           "{\"cmd\":\"fence_crash\",\"node_id\":\"%s\",\"incarnation_id\":%" PRIu32 "}\n",
                           esc_node, boot_id);
    if (req_len < 0 || (size_t)req_len >= sizeof(req)) {
        close(fd);
        return -1;
    }

    if (write_all_fd(fd, req, (size_t)req_len) != 0) {
        fprintf(stderr, "simfaults_supervisor: write() to simdisk ctrl failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    char resp[1024];
    size_t resp_len = 0;
    bool got_line = false;
    while (resp_len + 1 < sizeof(resp)) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, SUPERVISOR_CTRL_TIMEOUT_MS);
        if (prc < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "simfaults_supervisor: poll() on simdisk ctrl failed: %s\n", strerror(errno));
            close(fd);
            return -1;
        }
        if (prc == 0) {
            fprintf(stderr, "simfaults_supervisor: timed out waiting for fence_crash reply\n");
            close(fd);
            return -1;
        }

        ssize_t n = read(fd, resp + resp_len, sizeof(resp) - 1 - resp_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "simfaults_supervisor: read() from simdisk ctrl failed: %s\n", strerror(errno));
            close(fd);
            return -1;
        }
        if (n == 0) break;
        resp_len += (size_t)n;
        resp[resp_len] = '\0';
        char *nl = strchr(resp, '\n');
        if (nl) {
            *nl = '\0';
            got_line = true;
            break;
        }
    }

    close(fd);
    if (!got_line) {
        fprintf(stderr, "simfaults_supervisor: unexpected EOF reading fence_crash reply\n");
        return -1;
    }

    if (parse_fence_crash_resp(resp, has_crash_id, crash_id_out) != 0) {
        fprintf(stderr, "simfaults_supervisor: fence_crash rejected: %s\n", resp);
        return -1;
    }
    return 0;
}

static int append_directive(struct supervisorState *st, const SimfaultsSupCmd *cmd) {
    if (st->dir_len == st->dir_cap) {
        size_t next_cap = (st->dir_cap == 0) ? 32 : st->dir_cap * 2;
        struct supDirective *grown = realloc(st->directives, next_cap * sizeof(*grown));
        if (!grown) return -1;
        st->directives = grown;
        st->dir_cap = next_cap;
    }
    st->directives[st->dir_len].cmd = *cmd;
    st->directives[st->dir_len].executed = false;
    st->dir_len++;
    return 0;
}

static int load_static_cfg(struct supervisorState *st) {
    if (!st->cfg_path) return 0;
    FILE *fp = fopen(st->cfg_path, "r");
    if (!fp) {
        fprintf(stderr, "simfaults_supervisor: failed to open --cfg '%s': %s\n",
                st->cfg_path, strerror(errno));
        return -1;
    }

    char line[1024];
    unsigned long lineno = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        lineno++;
        SimfaultsSupCmd cmd;
        int rc = simfaults_parse_sup_line(line, &cmd);
        if (rc < 0) {
            fprintf(stderr, "simfaults_supervisor: invalid directive in '%s' line %lu: %s\n",
                    st->cfg_path, lineno, line);
            fclose(fp);
            return -1;
        }
        if (rc == 1 && append_directive(st, &cmd) != 0) {
            fprintf(stderr, "simfaults_supervisor: out of memory loading directives\n");
            fclose(fp);
            return -1;
        }
    }
    fclose(fp);
    return 0;
}

static void poll_live_file(struct supervisorState *st) {
    if (!st->live_file) return;
    int fd = open(st->live_file, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;

    struct stat sb;
    if (fstat(fd, &sb) != 0) {
        close(fd);
        return;
    }
    if (sb.st_size < st->live_offset) {
        st->live_offset = 0;
        st->live_partial_len = 0;
    }
    if (sb.st_size == st->live_offset) {
        close(fd);
        return;
    }
    if (lseek(fd, st->live_offset, SEEK_SET) < 0) {
        close(fd);
        return;
    }

    char chunk[4096];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        st->live_offset += n;

        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\n') {
                st->live_partial[st->live_partial_len] = '\0';
                SimfaultsSupCmd cmd;
                int rc = simfaults_parse_sup_line(st->live_partial, &cmd);
                if (rc == 1) {
                    (void)append_directive(st, &cmd);
                } else if (rc < 0) {
                    fprintf(stderr, "simfaults_supervisor: ignoring invalid live line: %s\n",
                            st->live_partial);
                }
                st->live_partial_len = 0;
            } else if (st->live_partial_len + 1 < sizeof(st->live_partial)) {
                st->live_partial[st->live_partial_len++] = c;
            }
        }
    }
    close(fd);
}

static pid_t waitpid_blocking(pid_t pid, int *status) {
    for (;;) {
        pid_t rc = waitpid(pid, status, 0);
        if (rc < 0 && errno == EINTR) continue;
        return rc;
    }
}

static int spawn_child(struct supervisorState *st) {
    uint32_t next_boot = st->cur_boot_id + 1;
    char boot_str[32];
    snprintf(boot_str, sizeof(boot_str), "%" PRIu32, next_boot);

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "simfaults_supervisor: fork() failed: %s\n", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        if (st->events_fd >= 0) close(st->events_fd);

        setenv("VALKEY_DST_NODE_ID", st->node_id, 1);
        setenv("VALKEY_DST_BOOT_ID", boot_str, 1);
        setenv("SIMDISK_NODE_ID", st->node_id, 1);
        setenv("SIMDISK_INCARNATION", boot_str, 1);
        setenv("SIMFAULTS_NODE_ID", st->node_id, 0);
        char origin_buf[32];
        snprintf(origin_buf, sizeof(origin_buf), "%" PRId64, st->origin_ns);
        setenv("SIMFAULTS_ORIGIN_NS", origin_buf, 0);

        if (st->trace_file) setenv("VALKEY_DST_TRACE_FILE", st->trace_file, 1);
        if (st->simdisk_dir) setenv("SIMDISK_DIR", st->simdisk_dir, 1);
        if (st->simdisk_addr) setenv("SIMDISK_ADDR", st->simdisk_addr, 1);
        if (st->simdisk_scratch_dir) setenv("SIMDISK_SCRATCH_DIR", st->simdisk_scratch_dir, 1);
        if (st->has_child_preload) {
            if (st->child_preload[0] != '\0') {
                setenv("LD_PRELOAD", st->child_preload, 1);
            } else {
                unsetenv("LD_PRELOAD");
            }
        }

        execvp(st->child_argv[0], st->child_argv);
        fprintf(stderr, "simfaults_supervisor: execvp('%s') failed: %s\n",
                st->child_argv[0], strerror(errno));
        _exit(127);
    }

    (void)setpgid(pid, pid);
    st->cur_boot_id = next_boot;
    st->child_pid = pid;
    emit_supervisor_event(st, elapsed_us_from(st->origin_ns), st->cur_boot_id, "boot_spawn",
                          (uint32_t)pid, true, false, 0, false, 0, false, 0);
    return 0;
}

static void handle_unsolicited_exit(struct supervisorState *st, pid_t dead_pid, int status) {
    bool has_crash_id = false;
    uint32_t crash_id = 0;

    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        if (code != 0) {
            (void)kill(-dead_pid, SIGKILL);
            (void)simdisk_fence_crash(st, st->cur_boot_id, &has_crash_id, &crash_id);
        }
        emit_supervisor_event(st, elapsed_us_from(st->origin_ns), st->cur_boot_id, "self_exit",
                              (uint32_t)dead_pid, false, true, (int32_t)code, false, 0,
                              has_crash_id, crash_id);
        if (code == 1 && st->auto_restart_ms > 0) {
            st->pending_restart = true;
            st->restart_at_ms = elapsed_ms_from(st->origin_ns) + st->auto_restart_ms;
        }
    } else if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        (void)kill(-dead_pid, SIGKILL);
        (void)simdisk_fence_crash(st, st->cur_boot_id, &has_crash_id, &crash_id);
        emit_supervisor_event(st, elapsed_us_from(st->origin_ns), st->cur_boot_id,
                              "unexpected_signal", (uint32_t)dead_pid, false, false, 0,
                              true, (int32_t)sig, has_crash_id, crash_id);
        st->pending_restart = false;
    }
}

static void execute_scheduled_crash(struct supervisorState *st, const SimfaultsSupCmd *cmd) {
    if (st->child_pid <= 0) return;
    if (cmd->target_boot_id > 0 && cmd->target_boot_id != st->cur_boot_id) return;

    pid_t dead_pid = st->child_pid;
    /* Kill the entire process group so BGSAVE/BGREWRITEAOF fork children die atomically
     * with the parent on simulated power loss. */
    (void)kill(-dead_pid, SIGKILL);
    (void)kill(dead_pid, SIGKILL);
    int status = 0;
    (void)waitpid_blocking(dead_pid, &status);
    st->child_pid = -1;

    /* If the child had already terminated from a self-exit or fatal signal
     * before SIGKILL was delivered, report the real termination rather than
     * masking it as a scheduled crash. */
    if (!(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)) {
        handle_unsolicited_exit(st, dead_pid, status);
        return;
    }

    bool has_crash_id = false;
    uint32_t crash_id = 0;
    (void)simdisk_fence_crash(st, st->cur_boot_id, &has_crash_id, &crash_id);

    emit_supervisor_event(st, elapsed_us_from(st->origin_ns), st->cur_boot_id, "scheduled_crash",
                          (uint32_t)dead_pid, true, false, 0, true, SIGKILL,
                          has_crash_id, crash_id);

    if (cmd->has_restart_delay) {
        st->pending_restart = true;
        st->restart_at_ms = elapsed_ms_from(st->origin_ns) + cmd->restart_delay_ms;
    } else {
        st->pending_restart = false;
    }
}

static void shutdown_child_cleanly(struct supervisorState *st) {
    if (st->child_pid <= 0) return;

    (void)kill(st->child_pid, SIGTERM);
    int status = 0;
    for (int i = 0; i < SUPERVISOR_SHUTDOWN_GRACE_TICKS; i++) {
        pid_t rc = waitpid(st->child_pid, &status, WNOHANG);
        if (rc == st->child_pid || (rc < 0 && errno == ECHILD)) {
            st->child_pid = -1;
            return;
        }
        sleep_ms(SUPERVISOR_POLL_MS);
    }

    (void)kill(-st->child_pid, SIGKILL);
    (void)kill(st->child_pid, SIGKILL);
    (void)waitpid_blocking(st->child_pid, &status);
    st->child_pid = -1;
}

static void print_usage(void) {
    fprintf(stderr,
            "Usage: simfaults_supervisor --node-id <id> --events-file <path> [options] -- <cmd> [args...]\n"
            "Options:\n"
            "  --cfg <path>                 Static supervisor directive file\n"
            "  --live-file <path>           Append-only live directive file polled every 10ms\n"
            "  --simdisk-ctrl <ip:port>     simdisk control endpoint for synchronous fence_crash\n"
            "  --child-preload <str>        LD_PRELOAD set exclusively in child process\n"
            "  --trace-file <path>          VALKEY_DST_TRACE_FILE passed to child\n"
            "  --simdisk-dir <path>         SIMDISK_DIR passed to child\n"
            "  --simdisk-addr <ip:port>     SIMDISK_ADDR passed to child\n"
            "  --simdisk-scratch-dir <path> SIMDISK_SCRATCH_DIR passed to child\n"
            "  --origin-ns <i64|now>        Monotonic origin timestamp in ns\n"
            "  --auto-restart-ms <u64>      Auto-restart delay after exit(1); 0 disables\n"
            "  --stop-after-ms <u64>        Clean exit deadline in ms; 0 disables\n");
}

int main(int argc, char **argv) {
    struct supervisorState st;
    memset(&st, 0, sizeof(st));
    st.events_fd = -1;
    st.child_pid = -1;
    const char *origin_arg = NULL;
    const char *simdisk_ctrl_arg = NULL;

    int i = 1;
    while (i < argc) {
        if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "simfaults_supervisor: missing value for option '%s'\n", argv[i]);
            print_usage();
            return 2;
        }

        const char *opt = argv[i];
        const char *val = argv[i + 1];
        i += 2;

        if (strcmp(opt, "--node-id") == 0) {
            st.node_id = val;
        } else if (strcmp(opt, "--events-file") == 0) {
            st.events_file = val;
        } else if (strcmp(opt, "--cfg") == 0) {
            st.cfg_path = val;
        } else if (strcmp(opt, "--live-file") == 0) {
            st.live_file = val;
        } else if (strcmp(opt, "--simdisk-ctrl") == 0) {
            simdisk_ctrl_arg = val;
        } else if (strcmp(opt, "--child-preload") == 0) {
            st.child_preload = val;
            st.has_child_preload = true;
        } else if (strcmp(opt, "--trace-file") == 0) {
            st.trace_file = val;
        } else if (strcmp(opt, "--simdisk-dir") == 0) {
            st.simdisk_dir = val;
        } else if (strcmp(opt, "--simdisk-addr") == 0) {
            st.simdisk_addr = val;
        } else if (strcmp(opt, "--simdisk-scratch-dir") == 0) {
            st.simdisk_scratch_dir = val;
        } else if (strcmp(opt, "--origin-ns") == 0) {
            origin_arg = val;
        } else if (strcmp(opt, "--auto-restart-ms") == 0) {
            if (!simfaults_parse_u64_strict(val, &st.auto_restart_ms)) {
                fprintf(stderr, "simfaults_supervisor: invalid --auto-restart-ms '%s'\n", val);
                return 2;
            }
        } else if (strcmp(opt, "--stop-after-ms") == 0) {
            if (!simfaults_parse_u64_strict(val, &st.stop_after_ms)) {
                fprintf(stderr, "simfaults_supervisor: invalid --stop-after-ms '%s'\n", val);
                return 2;
            }
        } else {
            fprintf(stderr, "simfaults_supervisor: unknown option '%s'\n", opt);
            print_usage();
            return 2;
        }
    }

    if (!st.node_id || st.node_id[0] == '\0' || !st.events_file || st.events_file[0] == '\0' ||
        i >= argc) {
        fprintf(stderr,
                "simfaults_supervisor: --node-id, --events-file, and -- <cmd> are required\n");
        print_usage();
        return 2;
    }
    st.child_argv = &argv[i];

    if (simdisk_ctrl_arg && simdisk_ctrl_arg[0] != '\0') {
        if (parse_ipv4_port(simdisk_ctrl_arg, &st.simdisk_ctrl_addr) != 0) {
            fprintf(stderr, "simfaults_supervisor: invalid --simdisk-ctrl '%s'\n",
                    simdisk_ctrl_arg);
            return 2;
        }
        st.has_simdisk_ctrl = true;
    }

    if (simfaults_parse_origin_ns(origin_arg, mono_now_ns(), &st.origin_ns) != 0) {
        fprintf(stderr, "simfaults_supervisor: invalid --origin-ns '%s'\n",
                origin_arg ? origin_arg : "");
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = supervisor_handle_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    st.events_fd = open(st.events_file, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (st.events_fd < 0) {
        fprintf(stderr, "simfaults_supervisor: failed to open --events-file '%s': %s\n",
                st.events_file, strerror(errno));
        return 2;
    }

    if (load_static_cfg(&st) != 0) {
        close(st.events_fd);
        free(st.directives);
        return 2;
    }

    if (spawn_child(&st) != 0) {
        close(st.events_fd);
        free(st.directives);
        return 1;
    }

    for (;;) {
        uint64_t now_ms = elapsed_ms_from(st.origin_ns);
        if (stop_requested || (st.stop_after_ms > 0 && now_ms >= st.stop_after_ms)) {
            shutdown_child_cleanly(&st);
            break;
        }

        poll_live_file(&st);

        if (st.child_pid > 0) {
            int status = 0;
            pid_t w = waitpid(st.child_pid, &status, WNOHANG);
            if (w == st.child_pid) {
                pid_t dead_pid = st.child_pid;
                st.child_pid = -1;
                handle_unsolicited_exit(&st, dead_pid, status);
            }
        }

        now_ms = elapsed_ms_from(st.origin_ns);
        for (size_t d = 0; d < st.dir_len; d++) {
            if (st.directives[d].executed || st.directives[d].cmd.at_ms > now_ms) continue;
            st.directives[d].executed = true;
            if (st.directives[d].cmd.kind == SIMFAULTS_SUP_CRASH) {
                execute_scheduled_crash(&st, &st.directives[d].cmd);
            } else if (st.directives[d].cmd.kind == SIMFAULTS_SUP_RESTART) {
                if (st.child_pid <= 0) {
                    st.pending_restart = false;
                    (void)spawn_child(&st);
                }
            }
        }

        if (st.child_pid <= 0 && st.pending_restart &&
            elapsed_ms_from(st.origin_ns) >= st.restart_at_ms) {
            st.pending_restart = false;
            (void)spawn_child(&st);
        }

        uint64_t wait_ms = SUPERVISOR_POLL_MS;
        if (st.stop_after_ms > 0) {
            uint64_t cur_ms = elapsed_ms_from(st.origin_ns);
            if (cur_ms >= st.stop_after_ms) {
                continue;
            }
            uint64_t rem = st.stop_after_ms - cur_ms;
            if (rem < wait_ms) wait_ms = rem;
        }
        sleep_ms(wait_ms);
    }

    close(st.events_fd);
    free(st.directives);
    return 0;
}
