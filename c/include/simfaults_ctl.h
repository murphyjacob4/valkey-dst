/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef VALKEY_DST_SIMFAULTS_CTL_H_
#define VALKEY_DST_SIMFAULTS_CTL_H_

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Default simulation clock origin: 2000-01-01T00:00:00Z in nanoseconds. */
#define SIMFAULTS_DEFAULT_ORIGIN_NS 946684800000000000LL
#define SIMFAULTS_MAX_NODE_NAME 64
#define SIMFAULTS_MAX_NODES 64

typedef enum SimfaultsClockTarget {
    SIMFAULTS_CLOCK_REALTIME = 1,
    SIMFAULTS_CLOCK_MONOTONIC = 2,
    SIMFAULTS_CLOCK_BOTH = 3
} SimfaultsClockTarget;

typedef enum SimfaultsPartitionDir {
    SIMFAULTS_PART_SYMMETRIC = 1,
    SIMFAULTS_PART_ONEWAY = 2
} SimfaultsPartitionDir;

typedef enum SimfaultsPartitionMode {
    SIMFAULTS_PART_BLACKHOLE = 1,
    SIMFAULTS_PART_REJECT_ECONNRESET = 2
} SimfaultsPartitionMode;

typedef enum SimfaultsSockIoMode {
    SIMFAULTS_SOCK_IO_SHORT_WRITE = 1,
    SIMFAULTS_SOCK_IO_EAGAIN = 2,
    SIMFAULTS_SOCK_IO_ECONNRESET = 3,
    SIMFAULTS_SOCK_IO_EPIPE = 4
} SimfaultsSockIoMode;

typedef struct SimfaultsEndpointSpec {
    char node[SIMFAULTS_MAX_NODE_NAME]; /* "*", mapped node name, or IPv4 literal */
    uint16_t port;                      /* 0 = all ports, 1..65535 = exact port */
} SimfaultsEndpointSpec;

typedef enum SimfaultsRuleKind {
    SIMFAULTS_RULE_NONE = 0,
    SIMFAULTS_RULE_CLOCK_SET = 1,
    SIMFAULTS_RULE_CLOCK_STEP = 2,
    SIMFAULTS_RULE_CLOCK_SKEW = 3,
    SIMFAULTS_RULE_PAUSE = 4,
    SIMFAULTS_RULE_PARTITION = 5,
    SIMFAULTS_RULE_HEAL = 6,
    SIMFAULTS_RULE_SOCK_IO_FAULT = 7,
    SIMFAULTS_RULE_SOCK_IO_CLEAR = 8
} SimfaultsRuleKind;

typedef struct SimfaultsRule {
    SimfaultsRuleKind kind;
    union {
        struct {
            uint64_t at_ms;
            int64_t wall_ms;
        } clock_set;
        struct {
            uint64_t at_ms;
            int64_t delta_us;
            SimfaultsClockTarget clock;
        } clock_step;
        struct {
            uint64_t start_ms;
            uint64_t end_ms;
            int32_t ppm;
            SimfaultsClockTarget clock;
        } clock_skew;
        struct {
            uint64_t start_ms;
            uint64_t end_ms;
            bool freeze_monotonic;
        } pause;
        struct {
            uint64_t start_ms;
            uint64_t end_ms;
            SimfaultsEndpointSpec src;
            SimfaultsEndpointSpec dst;
            SimfaultsPartitionDir direction;
            SimfaultsPartitionMode mode;
        } partition;
        struct {
            uint64_t at_ms;
            SimfaultsEndpointSpec src;
            SimfaultsEndpointSpec dst;
        } heal;
        struct {
            uint64_t start_ms;
            uint64_t duration_ms;
            SimfaultsSockIoMode mode;
            uint32_t every_n;
            uint32_t short_bytes;
        } sock_io_fault;
        struct {
            uint64_t at_ms;
        } sock_io_clear;
    } u;
} SimfaultsRule;

typedef enum SimfaultsSupKind {
    SIMFAULTS_SUP_NONE = 0,
    SIMFAULTS_SUP_CRASH = 1,
    SIMFAULTS_SUP_RESTART = 2
} SimfaultsSupKind;

typedef struct SimfaultsSupCmd {
    SimfaultsSupKind kind;
    uint64_t at_ms;
    uint32_t target_boot_id; /* 0 = any active incarnation */
    bool has_restart_delay;
    uint64_t restart_delay_ms;
} SimfaultsSupCmd;

typedef struct SimfaultsNodeEntry {
    char name[SIMFAULTS_MAX_NODE_NAME];
    uint32_t ipv4_net; /* IPv4 address in network byte order */
} SimfaultsNodeEntry;

typedef struct SimfaultsNodeMap {
    SimfaultsNodeEntry entries[SIMFAULTS_MAX_NODES];
    size_t count;
} SimfaultsNodeMap;

static inline bool simfaults_parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !out || !isdigit((unsigned char)s[0])) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static inline bool simfaults_parse_u32_strict(const char *s, uint32_t *out) {
    uint64_t v = 0;
    if (!out || !simfaults_parse_u64_strict(s, &v) || v > UINT32_MAX) return false;
    *out = (uint32_t)v;
    return true;
}

static inline bool simfaults_parse_i64_strict(const char *s, int64_t *out) {
    if (!s || !out || s[0] == '\0') return false;
    const char *digits = s;
    if (digits[0] == '-' || digits[0] == '+') digits++;
    if (!isdigit((unsigned char)digits[0])) return false;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    *out = (int64_t)v;
    return true;
}

static inline bool simfaults_parse_i32_strict(const char *s, int32_t *out) {
    int64_t v = 0;
    if (!out || !simfaults_parse_i64_strict(s, &v) || v < INT32_MIN || v > INT32_MAX) return false;
    *out = (int32_t)v;
    return true;
}

/* Splits a control line into whitespace-separated tokens, stripping '#...' comments.
 * Returns token count on success, or (size_t)-1 on line overflow or excess tokens. */
static inline size_t simfaults_split_tokens(const char *line, char *scratch, size_t scratch_cap, char **toks, size_t max_toks) {
    if (!line || !scratch || scratch_cap < 2 || !toks) return (size_t)-1;
    size_t len = 0;
    while (line[len] != '\0' && line[len] != '\n' && line[len] != '\r' && line[len] != '#') {
        if (len + 1 >= scratch_cap) return (size_t)-1;
        scratch[len] = line[len];
        len++;
    }
    scratch[len] = '\0';

    size_t n = 0;
    char *p = scratch;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        if (*p == '\0') break;
        if (n >= max_toks) return (size_t)-1;
        toks[n++] = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) p++;
        if (*p != '\0') {
            *p = '\0';
            p++;
        }
    }
    return n;
}

static inline const char *simfaults_clock_target_str(SimfaultsClockTarget target) {
    switch (target) {
    case SIMFAULTS_CLOCK_REALTIME: return "realtime";
    case SIMFAULTS_CLOCK_MONOTONIC: return "monotonic";
    case SIMFAULTS_CLOCK_BOTH: return "both";
    default: return "unknown";
    }
}

static inline bool simfaults_parse_clock_target(const char *tok, SimfaultsClockTarget *out) {
    if (!tok || !out) return false;
    if (strcmp(tok, "realtime") == 0) {
        *out = SIMFAULTS_CLOCK_REALTIME;
        return true;
    }
    if (strcmp(tok, "monotonic") == 0) {
        *out = SIMFAULTS_CLOCK_MONOTONIC;
        return true;
    }
    if (strcmp(tok, "both") == 0) {
        *out = SIMFAULTS_CLOCK_BOTH;
        return true;
    }
    return false;
}

static inline const char *simfaults_partition_dir_str(SimfaultsPartitionDir dir) {
    switch (dir) {
    case SIMFAULTS_PART_SYMMETRIC: return "symmetric";
    case SIMFAULTS_PART_ONEWAY: return "oneway";
    default: return "unknown";
    }
}

static inline bool simfaults_parse_partition_dir(const char *tok, SimfaultsPartitionDir *out) {
    if (!tok || !out) return false;
    if (strcmp(tok, "symmetric") == 0) {
        *out = SIMFAULTS_PART_SYMMETRIC;
        return true;
    }
    if (strcmp(tok, "oneway") == 0) {
        *out = SIMFAULTS_PART_ONEWAY;
        return true;
    }
    return false;
}

static inline const char *simfaults_partition_mode_str(SimfaultsPartitionMode mode) {
    switch (mode) {
    case SIMFAULTS_PART_BLACKHOLE: return "blackhole";
    case SIMFAULTS_PART_REJECT_ECONNRESET: return "reject_econnreset";
    default: return "unknown";
    }
}

static inline bool simfaults_parse_partition_mode(const char *tok, SimfaultsPartitionMode *out) {
    if (!tok || !out) return false;
    if (strcmp(tok, "blackhole") == 0) {
        *out = SIMFAULTS_PART_BLACKHOLE;
        return true;
    }
    if (strcmp(tok, "reject_econnreset") == 0) {
        *out = SIMFAULTS_PART_REJECT_ECONNRESET;
        return true;
    }
    return false;
}

static inline const char *simfaults_sock_io_mode_str(SimfaultsSockIoMode mode) {
    switch (mode) {
    case SIMFAULTS_SOCK_IO_SHORT_WRITE: return "short_write";
    case SIMFAULTS_SOCK_IO_EAGAIN: return "eagain";
    case SIMFAULTS_SOCK_IO_ECONNRESET: return "econnreset";
    case SIMFAULTS_SOCK_IO_EPIPE: return "epipe";
    default: return "unknown";
    }
}

static inline bool simfaults_parse_sock_io_mode(const char *tok, SimfaultsSockIoMode *out) {
    if (!tok || !out) return false;
    if (strcmp(tok, "short_write") == 0) {
        *out = SIMFAULTS_SOCK_IO_SHORT_WRITE;
        return true;
    }
    if (strcmp(tok, "eagain") == 0) {
        *out = SIMFAULTS_SOCK_IO_EAGAIN;
        return true;
    }
    if (strcmp(tok, "econnreset") == 0) {
        *out = SIMFAULTS_SOCK_IO_ECONNRESET;
        return true;
    }
    if (strcmp(tok, "epipe") == 0) {
        *out = SIMFAULTS_SOCK_IO_EPIPE;
        return true;
    }
    return false;
}

/* Parses an endpoint spec token "<node_or_ip_or_*>" or "<node_or_ip_or_*>:<port>".
 * Port must be in 1..65535 when present (port == 0 means no port filter). */
static inline bool simfaults_parse_endpoint_spec(const char *tok, SimfaultsEndpointSpec *out) {
    if (!tok || tok[0] == '\0' || !out) return false;
    memset(out, 0, sizeof(*out));

    const char *colon = strchr(tok, ':');
    if (colon != NULL) {
        /* Reject multiple colons or empty host/port. */
        if (strchr(colon + 1, ':') != NULL) return false;
        size_t node_len = (size_t)(colon - tok);
        if (node_len == 0 || node_len >= SIMFAULTS_MAX_NODE_NAME) return false;
        uint32_t port_u32 = 0;
        if (!simfaults_parse_u32_strict(colon + 1, &port_u32) || port_u32 == 0 || port_u32 > 65535u) {
            return false;
        }
        memcpy(out->node, tok, node_len);
        out->node[node_len] = '\0';
        out->port = (uint16_t)port_u32;
        return true;
    }

    size_t node_len = strlen(tok);
    if (node_len == 0 || node_len >= SIMFAULTS_MAX_NODE_NAME) return false;
    memcpy(out->node, tok, node_len + 1);
    out->port = 0;
    return true;
}

static inline int simfaults_format_endpoint_spec(const SimfaultsEndpointSpec *ep, char *buf, size_t cap) {
    if (!ep || ep->node[0] == '\0' || !buf || cap == 0) return -1;
    int n = (ep->port != 0) ? snprintf(buf, cap, "%s:%" PRIu16, ep->node, ep->port)
                            : snprintf(buf, cap, "%s", ep->node);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

/* Parses a single fault rule line for libsimfaults_preload.
 * Returns 1 if a rule was parsed, 0 for blank/comment lines, -1 on error. */
static inline int simfaults_parse_rule_line(const char *line, SimfaultsRule *out) {
    if (!line || !out) return -1;
    memset(out, 0, sizeof(*out));

    char scratch[512];
    char *toks[8];
    size_t n = simfaults_split_tokens(line, scratch, sizeof(scratch), toks, 8);
    if (n == (size_t)-1) return -1;
    if (n == 0) {
        out->kind = SIMFAULTS_RULE_NONE;
        return 0;
    }

    if (strcmp(toks[0], "CLOCK_SET") == 0) {
        if (n != 3) return -1;
        uint64_t at_ms = 0;
        int64_t wall_ms = 0;
        if (!simfaults_parse_u64_strict(toks[1], &at_ms)) return -1;
        if (!simfaults_parse_i64_strict(toks[2], &wall_ms)) return -1;
        out->kind = SIMFAULTS_RULE_CLOCK_SET;
        out->u.clock_set.at_ms = at_ms;
        out->u.clock_set.wall_ms = wall_ms;
        return 1;
    }

    if (strcmp(toks[0], "CLOCK_STEP") == 0) {
        if (n != 4) return -1;
        uint64_t at_ms = 0;
        int64_t delta_us = 0;
        SimfaultsClockTarget target = SIMFAULTS_CLOCK_REALTIME;
        if (!simfaults_parse_u64_strict(toks[1], &at_ms)) return -1;
        if (!simfaults_parse_i64_strict(toks[2], &delta_us)) return -1;
        if (!simfaults_parse_clock_target(toks[3], &target)) return -1;
        out->kind = SIMFAULTS_RULE_CLOCK_STEP;
        out->u.clock_step.at_ms = at_ms;
        out->u.clock_step.delta_us = delta_us;
        out->u.clock_step.clock = target;
        return 1;
    }

    if (strcmp(toks[0], "CLOCK_SKEW") == 0) {
        if (n != 5) return -1;
        uint64_t start_ms = 0;
        uint64_t end_ms = 0;
        int32_t ppm = 0;
        SimfaultsClockTarget target = SIMFAULTS_CLOCK_REALTIME;
        if (!simfaults_parse_u64_strict(toks[1], &start_ms)) return -1;
        if (!simfaults_parse_u64_strict(toks[2], &end_ms)) return -1;
        if (end_ms <= start_ms) return -1;
        if (!simfaults_parse_i32_strict(toks[3], &ppm)) return -1;
        if (ppm < -500000) return -1;
        if (!simfaults_parse_clock_target(toks[4], &target)) return -1;
        out->kind = SIMFAULTS_RULE_CLOCK_SKEW;
        out->u.clock_skew.start_ms = start_ms;
        out->u.clock_skew.end_ms = end_ms;
        out->u.clock_skew.ppm = ppm;
        out->u.clock_skew.clock = target;
        return 1;
    }

    if (strcmp(toks[0], "PAUSE") == 0) {
        if (n != 4) return -1;
        uint64_t start_ms = 0;
        uint64_t end_ms = 0;
        if (!simfaults_parse_u64_strict(toks[1], &start_ms)) return -1;
        if (!simfaults_parse_u64_strict(toks[2], &end_ms)) return -1;
        if (end_ms <= start_ms) return -1;
        bool freeze_mono = false;
        if (strcmp(toks[3], "0") == 0) {
            freeze_mono = false;
        } else if (strcmp(toks[3], "1") == 0) {
            freeze_mono = true;
        } else {
            return -1;
        }
        out->kind = SIMFAULTS_RULE_PAUSE;
        out->u.pause.start_ms = start_ms;
        out->u.pause.end_ms = end_ms;
        out->u.pause.freeze_monotonic = freeze_mono;
        return 1;
    }

    if (strcmp(toks[0], "PARTITION") == 0) {
        if (n != 6 && n != 7) return -1;
        uint64_t start_ms = 0;
        uint64_t end_ms = 0;
        SimfaultsEndpointSpec src;
        SimfaultsEndpointSpec dst;
        SimfaultsPartitionDir dir = SIMFAULTS_PART_SYMMETRIC;
        SimfaultsPartitionMode mode = SIMFAULTS_PART_BLACKHOLE;
        if (!simfaults_parse_u64_strict(toks[1], &start_ms)) return -1;
        if (!simfaults_parse_u64_strict(toks[2], &end_ms)) return -1;
        if (end_ms <= start_ms) return -1;
        if (!simfaults_parse_endpoint_spec(toks[3], &src)) return -1;
        if (!simfaults_parse_endpoint_spec(toks[4], &dst)) return -1;
        if (!simfaults_parse_partition_dir(toks[5], &dir)) return -1;
        if (n == 7 && !simfaults_parse_partition_mode(toks[6], &mode)) return -1;
        out->kind = SIMFAULTS_RULE_PARTITION;
        out->u.partition.start_ms = start_ms;
        out->u.partition.end_ms = end_ms;
        out->u.partition.src = src;
        out->u.partition.dst = dst;
        out->u.partition.direction = dir;
        out->u.partition.mode = mode;
        return 1;
    }

    if (strcmp(toks[0], "HEAL") == 0) {
        if (n != 4) return -1;
        uint64_t at_ms = 0;
        SimfaultsEndpointSpec src;
        SimfaultsEndpointSpec dst;
        if (!simfaults_parse_u64_strict(toks[1], &at_ms)) return -1;
        if (!simfaults_parse_endpoint_spec(toks[2], &src)) return -1;
        if (!simfaults_parse_endpoint_spec(toks[3], &dst)) return -1;
        out->kind = SIMFAULTS_RULE_HEAL;
        out->u.heal.at_ms = at_ms;
        out->u.heal.src = src;
        out->u.heal.dst = dst;
        return 1;
    }

    if (strcmp(toks[0], "SOCK_IO_FAULT") == 0) {
        if (n != 5 && n != 6) return -1;
        uint64_t start_ms = 0;
        uint64_t duration_ms = 0;
        SimfaultsSockIoMode mode = SIMFAULTS_SOCK_IO_SHORT_WRITE;
        uint32_t every_n = 0;
        uint32_t short_bytes = 0;
        if (!simfaults_parse_u64_strict(toks[1], &start_ms)) return -1;
        if (!simfaults_parse_u64_strict(toks[2], &duration_ms) || duration_ms == 0) return -1;
        if (start_ms > UINT64_MAX - duration_ms) return -1;
        if (!simfaults_parse_sock_io_mode(toks[3], &mode)) return -1;
        if (!simfaults_parse_u32_strict(toks[4], &every_n) || every_n == 0) return -1;
        if (n == 6) {
            if (!simfaults_parse_u32_strict(toks[5], &short_bytes)) return -1;
        }
        if (mode == SIMFAULTS_SOCK_IO_SHORT_WRITE && (n != 6 || short_bytes == 0)) return -1;
        out->kind = SIMFAULTS_RULE_SOCK_IO_FAULT;
        out->u.sock_io_fault.start_ms = start_ms;
        out->u.sock_io_fault.duration_ms = duration_ms;
        out->u.sock_io_fault.mode = mode;
        out->u.sock_io_fault.every_n = every_n;
        out->u.sock_io_fault.short_bytes = short_bytes;
        return 1;
    }

    if (strcmp(toks[0], "SOCK_IO_CLEAR") == 0) {
        if (n != 2) return -1;
        uint64_t at_ms = 0;
        if (!simfaults_parse_u64_strict(toks[1], &at_ms)) return -1;
        out->kind = SIMFAULTS_RULE_SOCK_IO_CLEAR;
        out->u.sock_io_clear.at_ms = at_ms;
        return 1;
    }

    return -1;
}

/* Formats a canonical fault rule line without trailing newline.
 * Returns written byte count on success, or -1 on error/truncation. */
static inline int simfaults_format_rule_line(const SimfaultsRule *rule, char *buf, size_t cap) {
    if (!rule || !buf || cap == 0) return -1;
    int n = -1;
    switch (rule->kind) {
    case SIMFAULTS_RULE_CLOCK_SET:
        n = snprintf(buf, cap, "CLOCK_SET %" PRIu64 " %" PRId64, rule->u.clock_set.at_ms, rule->u.clock_set.wall_ms);
        break;
    case SIMFAULTS_RULE_CLOCK_STEP:
        n = snprintf(buf,
                     cap,
                     "CLOCK_STEP %" PRIu64 " %" PRId64 " %s",
                     rule->u.clock_step.at_ms,
                     rule->u.clock_step.delta_us,
                     simfaults_clock_target_str(rule->u.clock_step.clock));
        break;
    case SIMFAULTS_RULE_CLOCK_SKEW:
        if (rule->u.clock_skew.end_ms <= rule->u.clock_skew.start_ms || rule->u.clock_skew.ppm < -500000) return -1;
        n = snprintf(buf,
                     cap,
                     "CLOCK_SKEW %" PRIu64 " %" PRIu64 " %" PRId32 " %s",
                     rule->u.clock_skew.start_ms,
                     rule->u.clock_skew.end_ms,
                     rule->u.clock_skew.ppm,
                     simfaults_clock_target_str(rule->u.clock_skew.clock));
        break;
    case SIMFAULTS_RULE_PAUSE:
        if (rule->u.pause.end_ms <= rule->u.pause.start_ms) return -1;
        n = snprintf(buf,
                     cap,
                     "PAUSE %" PRIu64 " %" PRIu64 " %d",
                     rule->u.pause.start_ms,
                     rule->u.pause.end_ms,
                     rule->u.pause.freeze_monotonic ? 1 : 0);
        break;
    case SIMFAULTS_RULE_PARTITION: {
        if (rule->u.partition.end_ms <= rule->u.partition.start_ms) return -1;
        char src_buf[SIMFAULTS_MAX_NODE_NAME + 8];
        char dst_buf[SIMFAULTS_MAX_NODE_NAME + 8];
        if (simfaults_format_endpoint_spec(&rule->u.partition.src, src_buf, sizeof(src_buf)) < 0) return -1;
        if (simfaults_format_endpoint_spec(&rule->u.partition.dst, dst_buf, sizeof(dst_buf)) < 0) return -1;
        n = snprintf(buf,
                     cap,
                     "PARTITION %" PRIu64 " %" PRIu64 " %s %s %s %s",
                     rule->u.partition.start_ms,
                     rule->u.partition.end_ms,
                     src_buf,
                     dst_buf,
                     simfaults_partition_dir_str(rule->u.partition.direction),
                     simfaults_partition_mode_str(rule->u.partition.mode));
        break;
    }
    case SIMFAULTS_RULE_HEAL: {
        char src_buf[SIMFAULTS_MAX_NODE_NAME + 8];
        char dst_buf[SIMFAULTS_MAX_NODE_NAME + 8];
        if (simfaults_format_endpoint_spec(&rule->u.heal.src, src_buf, sizeof(src_buf)) < 0) return -1;
        if (simfaults_format_endpoint_spec(&rule->u.heal.dst, dst_buf, sizeof(dst_buf)) < 0) return -1;
        n = snprintf(buf, cap, "HEAL %" PRIu64 " %s %s", rule->u.heal.at_ms, src_buf, dst_buf);
        break;
    }
    case SIMFAULTS_RULE_SOCK_IO_FAULT:
        if (rule->u.sock_io_fault.duration_ms == 0 || rule->u.sock_io_fault.every_n == 0) return -1;
        if (rule->u.sock_io_fault.start_ms > UINT64_MAX - rule->u.sock_io_fault.duration_ms) return -1;
        if (rule->u.sock_io_fault.mode == SIMFAULTS_SOCK_IO_SHORT_WRITE && rule->u.sock_io_fault.short_bytes == 0) {
            return -1;
        }
        n = snprintf(buf,
                     cap,
                     "SOCK_IO_FAULT %" PRIu64 " %" PRIu64 " %s %" PRIu32 " %" PRIu32,
                     rule->u.sock_io_fault.start_ms,
                     rule->u.sock_io_fault.duration_ms,
                     simfaults_sock_io_mode_str(rule->u.sock_io_fault.mode),
                     rule->u.sock_io_fault.every_n,
                     rule->u.sock_io_fault.short_bytes);
        break;
    case SIMFAULTS_RULE_SOCK_IO_CLEAR:
        n = snprintf(buf, cap, "SOCK_IO_CLEAR %" PRIu64, rule->u.sock_io_clear.at_ms);
        break;
    case SIMFAULTS_RULE_NONE:
    default: return -1;
    }
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

/* Parses a single supervisor directive line (CRASH / RESTART).
 * Returns 1 if parsed, 0 for blank/comment lines, -1 on error. */
static inline int simfaults_parse_sup_line(const char *line, SimfaultsSupCmd *out) {
    if (!line || !out) return -1;
    memset(out, 0, sizeof(*out));

    char scratch[512];
    char *toks[6];
    size_t n = simfaults_split_tokens(line, scratch, sizeof(scratch), toks, 6);
    if (n == (size_t)-1) return -1;
    if (n == 0) {
        out->kind = SIMFAULTS_SUP_NONE;
        return 0;
    }

    if (strcmp(toks[0], "CRASH") == 0) {
        if (n < 2 || n > 4) return -1;
        uint64_t at_ms = 0;
        uint32_t target_boot_id = 0;
        bool has_restart_delay = false;
        uint64_t restart_delay_ms = 0;

        if (!simfaults_parse_u64_strict(toks[1], &at_ms)) return -1;
        if (n >= 3 && !simfaults_parse_u32_strict(toks[2], &target_boot_id)) return -1;
        if (n == 4) {
            if (!simfaults_parse_u64_strict(toks[3], &restart_delay_ms)) return -1;
            has_restart_delay = true;
        }
        out->kind = SIMFAULTS_SUP_CRASH;
        out->at_ms = at_ms;
        out->target_boot_id = target_boot_id;
        out->has_restart_delay = has_restart_delay;
        out->restart_delay_ms = restart_delay_ms;
        return 1;
    }

    if (strcmp(toks[0], "RESTART") == 0) {
        if (n != 2) return -1;
        uint64_t at_ms = 0;
        if (!simfaults_parse_u64_strict(toks[1], &at_ms)) return -1;
        out->kind = SIMFAULTS_SUP_RESTART;
        out->at_ms = at_ms;
        return 1;
    }

    return -1;
}

/* Formats a canonical supervisor directive line without trailing newline.
 * Returns written byte count on success, or -1 on error/truncation. */
static inline int simfaults_format_sup_line(const SimfaultsSupCmd *cmd, char *buf, size_t cap) {
    if (!cmd || !buf || cap == 0) return -1;
    int n = -1;
    switch (cmd->kind) {
    case SIMFAULTS_SUP_CRASH:
        if (cmd->has_restart_delay) {
            n = snprintf(buf,
                         cap,
                         "CRASH %" PRIu64 " %" PRIu32 " %" PRIu64,
                         cmd->at_ms,
                         cmd->target_boot_id,
                         cmd->restart_delay_ms);
        } else if (cmd->target_boot_id != 0) {
            n = snprintf(buf, cap, "CRASH %" PRIu64 " %" PRIu32, cmd->at_ms, cmd->target_boot_id);
        } else {
            n = snprintf(buf, cap, "CRASH %" PRIu64, cmd->at_ms);
        }
        break;
    case SIMFAULTS_SUP_RESTART:
        n = snprintf(buf, cap, "RESTART %" PRIu64, cmd->at_ms);
        break;
    case SIMFAULTS_SUP_NONE:
    default: return -1;
    }
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

/* Parses comma-separated SIMFAULTS_NODE_MAP ("n1=11.0.0.1,n2=11.0.0.2,...").
 * Returns 0 on success, -1 on syntax/IPv4/duplicate/capacity error. */
static inline int simfaults_parse_node_map(const char *spec, SimfaultsNodeMap *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!spec || spec[0] == '\0') return 0;

    const char *p = spec;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        if (*p == '\0') break;

        const char *comma = strchr(p, ',');
        const char *end = comma ? comma : (p + strlen(p));
        while (end > p && isspace((unsigned char)end[-1])) end--;

        const char *eq = memchr(p, '=', (size_t)(end - p));
        if (!eq) return -1;

        const char *name_start = p;
        const char *name_end = eq;
        while (name_end > name_start && isspace((unsigned char)name_end[-1])) name_end--;

        const char *ip_start = eq + 1;
        while (ip_start < end && isspace((unsigned char)*ip_start)) ip_start++;

        size_t name_len = (size_t)(name_end - name_start);
        size_t ip_len = (size_t)(end - ip_start);
        if (name_len == 0 || name_len >= SIMFAULTS_MAX_NODE_NAME || ip_len == 0 || ip_len >= 64) return -1;
        if (name_len == 1 && name_start[0] == '*') return -1;
        for (size_t i = 0; i < name_len; i++) {
            if (isspace((unsigned char)name_start[i]) || name_start[i] == ',' || name_start[i] == '=') return -1;
        }

        char ip_buf[64];
        memcpy(ip_buf, ip_start, ip_len);
        ip_buf[ip_len] = '\0';

        struct in_addr addr;
        if (inet_pton(AF_INET, ip_buf, &addr) != 1 || addr.s_addr == 0) return -1;

        if (out->count >= SIMFAULTS_MAX_NODES) return -1;
        for (size_t i = 0; i < out->count; i++) {
            if (strlen(out->entries[i].name) == name_len && memcmp(out->entries[i].name, name_start, name_len) == 0) {
                return -1;
            }
        }

        memcpy(out->entries[out->count].name, name_start, name_len);
        out->entries[out->count].name[name_len] = '\0';
        out->entries[out->count].ipv4_net = addr.s_addr;
        out->count++;

        if (!comma) break;
        p = comma + 1;
        if (*p == '\0') return -1; /* Reject trailing dangling comma */
    }
    return 0;
}

/* Strictly resolves an endpoint token ("*", mapped node name, or non-zero IPv4 literal).
 * Sets *is_wildcard_out = true ONLY when token is literally "*".
 * Returns 0 on success, -1 on unknown/invalid endpoint (never returning 0 as wildcard). */
static inline int simfaults_resolve_endpoint(const SimfaultsNodeMap *map, const char *token, uint32_t *ipv4_net_out, bool *is_wildcard_out) {
    if (!token || token[0] == '\0' || !ipv4_net_out || !is_wildcard_out) return -1;
    if (strcmp(token, "*") == 0) {
        *ipv4_net_out = 0;
        *is_wildcard_out = true;
        return 0;
    }

    if (map) {
        for (size_t i = 0; i < map->count; i++) {
            if (strcmp(map->entries[i].name, token) == 0) {
                *ipv4_net_out = map->entries[i].ipv4_net;
                *is_wildcard_out = false;
                return 0;
            }
        }
    }

    struct in_addr addr;
    if (inet_pton(AF_INET, token, &addr) == 1 && addr.s_addr != 0) {
        *ipv4_net_out = addr.s_addr;
        *is_wildcard_out = false;
        return 0;
    }

    return -1;
}

/* Parses SIMFAULTS_ORIGIN_NS / --origin-ns:
 * - NULL or empty -> SIMFAULTS_DEFAULT_ORIGIN_NS
 * - "now" -> now_mono_ns
 * - signed 64-bit integer -> parsed value
 * Returns 0 on success, -1 on invalid syntax. */
static inline int simfaults_parse_origin_ns(const char *val, int64_t now_mono_ns, int64_t *out_ns) {
    if (!out_ns) return -1;
    if (!val || val[0] == '\0') {
        *out_ns = SIMFAULTS_DEFAULT_ORIGIN_NS;
        return 0;
    }
    if (strcmp(val, "now") == 0) {
        *out_ns = now_mono_ns;
        return 0;
    }
    return simfaults_parse_i64_strict(val, out_ns) ? 0 : -1;
}

#endif /* VALKEY_DST_SIMFAULTS_CTL_H_ */
