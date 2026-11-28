/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef VALKEY_DST_SIMDISK_WIRE_H
#define VALKEY_DST_SIMDISK_WIRE_H

#include <stdint.h>

#define SIMDISK_WIRE_MAGIC 0x5344534Bu /* "SDSK" */
#define SIMDISK_WIRE_VERSION 1u
#define SIMDISK_MAX_CHUNK_BYTES (4u * 1024u * 1024u)

#define SIMDISK_DEFAULT_HOST "11.0.0.100"
#define SIMDISK_DEFAULT_PORT 19001u

/* Wire RPC opcodes (1..=20). Must match crates/simdisk/src/wire.rs verbatim. */
typedef enum SimdiskOpcode {
    SIMDISK_OP_HELLO = 1,
    SIMDISK_OP_OPEN = 2,
    SIMDISK_OP_CLOSE = 3,
    SIMDISK_OP_DUP = 4,
    SIMDISK_OP_PREAD = 5,
    SIMDISK_OP_WRITE = 6,
    SIMDISK_OP_LSEEK = 7,
    SIMDISK_OP_TRUNCATE_PATH = 8,
    SIMDISK_OP_FTRUNCATE = 9,
    SIMDISK_OP_FSYNC = 10,
    SIMDISK_OP_FDATASYNC = 11,
    SIMDISK_OP_RENAME = 12,
    SIMDISK_OP_UNLINK = 13,
    SIMDISK_OP_MKDIR = 14,
    SIMDISK_OP_RMDIR = 15,
    SIMDISK_OP_STAT = 16,
    SIMDISK_OP_FSTAT = 17,
    SIMDISK_OP_READDIR = 18,
    SIMDISK_OP_FLOCK = 19,
    SIMDISK_OP_ACCESS = 20
} SimdiskOpcode;

/* HELLO connection role (encoded in SimdiskReqHdr.flags). */
typedef enum SimdiskConnRole {
    SIMDISK_ROLE_PRIMARY_SENTINEL = 1,
    SIMDISK_ROLE_RPC_WORKER = 2,
    SIMDISK_ROLE_FORK_CHILD_RPC_WORKER = 3
} SimdiskConnRole;

/* Portable wire flags for SIMDISK_OP_OPEN (SimdiskReqHdr.flags). */
#define SIMDISK_O_RDONLY 0x00000000u
#define SIMDISK_O_WRONLY 0x00000001u
#define SIMDISK_O_RDWR 0x00000002u
#define SIMDISK_O_ACCMODE 0x00000003u
#define SIMDISK_O_CREAT 0x00000040u
#define SIMDISK_O_EXCL 0x00000080u
#define SIMDISK_O_TRUNC 0x00000200u
#define SIMDISK_O_APPEND 0x00000400u
#define SIMDISK_O_DIRECTORY 0x00010000u
#define SIMDISK_O_NOFOLLOW 0x00020000u

/* Wire flags for SIMDISK_OP_PREAD and SIMDISK_OP_WRITE (SimdiskReqHdr.flags). */
#define SIMDISK_IO_SEQUENTIAL 0x00000000u
#define SIMDISK_IO_AT_OFFSET 0x00000001u

/* Portable whence values for SIMDISK_OP_LSEEK (SimdiskReqHdr.flags). */
#define SIMDISK_SEEK_SET 0u
#define SIMDISK_SEEK_CUR 1u
#define SIMDISK_SEEK_END 2u

/* Wire flags for SIMDISK_OP_RENAME (SimdiskReqHdr.flags). */
#define SIMDISK_RENAME_NORMAL 0u
#define SIMDISK_RENAME_NOREPLACE 1u
#define SIMDISK_RENAME_EXCHANGE 2u

/* Wire flags for SIMDISK_OP_FLOCK (SimdiskReqHdr.flags). */
#define SIMDISK_LOCK_SH 1u
#define SIMDISK_LOCK_EX 2u
#define SIMDISK_LOCK_NB 4u
#define SIMDISK_LOCK_UN 8u

/* Wire flags for SIMDISK_OP_ACCESS (SimdiskReqHdr.flags). */
#define SIMDISK_F_OK 0u
#define SIMDISK_X_OK 1u
#define SIMDISK_W_OK 2u
#define SIMDISK_R_OK 4u

/* Bitflags returned in SimdiskRespHdr.reserved for OPEN / DUP. */
#define SIMDISK_RESP_FLAG_IS_DIR 1u

/* Fixed little-endian request header (44 bytes). */
typedef struct __attribute__((packed)) SimdiskReqHdr {
    uint32_t magic;       /* SIMDISK_WIRE_MAGIC */
    uint16_t version;     /* SIMDISK_WIRE_VERSION */
    uint16_t opcode;      /* SimdiskOpcode */
    uint32_t flags;       /* Role, SIMDISK_O_*, IO mode, whence, rename/flock/access flags */
    uint64_t req_id;      /* Monotonic per-connection request ID */
    uint32_t pid;         /* Simulated process PID */
    int32_t fd_arg;       /* Local FD or parent_pid (for HELLO) */
    int64_t offset_arg;   /* Offset, truncate length, new_fd (DUP), or incarnation_id (HELLO) */
    uint32_t payload_len; /* Byte length of trailing payload */
    uint32_t reserved;    /* Requested len (PREAD) or mode (OPEN, MKDIR) */
} SimdiskReqHdr;

/* Fixed little-endian response header (40 bytes). */
typedef struct __attribute__((packed)) SimdiskRespHdr {
    uint32_t magic;       /* SIMDISK_WIRE_MAGIC */
    int32_t err_no;       /* 0 on success, positive Linux POSIX errno on failure */
    uint64_t req_id;      /* Echoed req_id */
    int64_t ret_val;      /* Byte count, new offset, entry count, or ofd_id */
    uint64_t inode;       /* Resolved InodeId (0 if N/A) */
    uint32_t payload_len; /* Byte length of trailing payload */
    uint32_t reserved;    /* Auxiliary flags (e.g. SIMDISK_RESP_FLAG_IS_DIR) */
} SimdiskRespHdr;

/* Fixed little-endian payload returned by STAT and FSTAT (24 bytes). */
typedef struct __attribute__((packed)) SimdiskWireStat {
    uint64_t ino;
    uint32_t mode; /* Includes S_IFREG (0100000) or S_IFDIR (0040000) */
    uint32_t nlink;
    uint64_t size;
} SimdiskWireStat;

_Static_assert(sizeof(SimdiskReqHdr) == 44, "SimdiskReqHdr must be 44 bytes");
_Static_assert(sizeof(SimdiskRespHdr) == 40, "SimdiskRespHdr must be 40 bytes");
_Static_assert(sizeof(SimdiskWireStat) == 24, "SimdiskWireStat must be 24 bytes");

#endif /* VALKEY_DST_SIMDISK_WIRE_H */
