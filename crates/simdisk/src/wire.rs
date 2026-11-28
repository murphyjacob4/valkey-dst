// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Binary little-endian RPC codec matching `c/include/simdisk_wire.h`.

use std::fmt;

/// Wire magic bytes (`"SDSK"` in little-endian).
pub const SIMDISK_WIRE_MAGIC: u32 = 0x5344_534B;

/// Wire protocol version.
pub const SIMDISK_WIRE_VERSION: u16 = 1;

/// Maximum payload chunk size (4 MiB).
pub const SIMDISK_MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Encoded byte length of [`SimdiskReqHdr`].
pub const SIMDISK_REQ_HDR_LEN: usize = 44;

/// Encoded byte length of [`SimdiskRespHdr`].
pub const SIMDISK_RESP_HDR_LEN: usize = 40;

/// Encoded byte length of [`SimdiskWireStat`].
pub const SIMDISK_STAT_PAYLOAD_LEN: usize = 24;

// Portable OPEN flags (hdr.flags for SIMDISK_OP_OPEN).
pub const SIMDISK_O_RDONLY: u32 = 0x0000;
pub const SIMDISK_O_WRONLY: u32 = 0x0001;
pub const SIMDISK_O_RDWR: u32 = 0x0002;
pub const SIMDISK_O_ACCMODE: u32 = 0x0003;
pub const SIMDISK_O_CREAT: u32 = 0x0040;
pub const SIMDISK_O_EXCL: u32 = 0x0080;
pub const SIMDISK_O_TRUNC: u32 = 0x0200;
pub const SIMDISK_O_APPEND: u32 = 0x0400;
pub const SIMDISK_O_DIRECTORY: u32 = 0x10000;
pub const SIMDISK_O_NOFOLLOW: u32 = 0x20000;

// Positional I/O flag bit for PREAD and WRITE (hdr.flags).
pub const SIMDISK_IO_AT_OFFSET: u32 = 0x0001;

// LSEEK whence values (hdr.flags).
pub const SIMDISK_SEEK_SET: u32 = 0;
pub const SIMDISK_SEEK_CUR: u32 = 1;
pub const SIMDISK_SEEK_END: u32 = 2;

// RENAME flags (hdr.flags).
pub const SIMDISK_RENAME_NOREPLACE: u32 = 1;
pub const SIMDISK_RENAME_EXCHANGE: u32 = 2;

// FLOCK flags (hdr.flags).
pub const SIMDISK_LOCK_SH: u32 = 1;
pub const SIMDISK_LOCK_EX: u32 = 2;
pub const SIMDISK_LOCK_NB: u32 = 4;
pub const SIMDISK_LOCK_UN: u32 = 8;

// ACCESS mode bits (hdr.flags).
pub const SIMDISK_F_OK: u32 = 0;
pub const SIMDISK_X_OK: u32 = 1;
pub const SIMDISK_W_OK: u32 = 2;
pub const SIMDISK_R_OK: u32 = 4;

/// Wire RPC opcodes (`1..=20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum WireOpcode {
    Hello = 1,
    Open = 2,
    Close = 3,
    Dup = 4,
    Pread = 5,
    Write = 6,
    Lseek = 7,
    TruncatePath = 8,
    Ftruncate = 9,
    Fsync = 10,
    Fdatasync = 11,
    Rename = 12,
    Unlink = 13,
    Mkdir = 14,
    Rmdir = 15,
    Stat = 16,
    Fstat = 17,
    Readdir = 18,
    Flock = 19,
    Access = 20,
}

impl TryFrom<u16> for WireOpcode {
    type Error = WireError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Open),
            3 => Ok(Self::Close),
            4 => Ok(Self::Dup),
            5 => Ok(Self::Pread),
            6 => Ok(Self::Write),
            7 => Ok(Self::Lseek),
            8 => Ok(Self::TruncatePath),
            9 => Ok(Self::Ftruncate),
            10 => Ok(Self::Fsync),
            11 => Ok(Self::Fdatasync),
            12 => Ok(Self::Rename),
            13 => Ok(Self::Unlink),
            14 => Ok(Self::Mkdir),
            15 => Ok(Self::Rmdir),
            16 => Ok(Self::Stat),
            17 => Ok(Self::Fstat),
            18 => Ok(Self::Readdir),
            19 => Ok(Self::Flock),
            20 => Ok(Self::Access),
            other => Err(WireError::UnknownOpcode(other)),
        }
    }
}

/// Connection role sent in `HELLO.flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ClientRole {
    PrimarySentinel = 1,
    RpcWorker = 2,
    ForkChildRpcWorker = 3,
}

impl TryFrom<u32> for ClientRole {
    type Error = WireError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::PrimarySentinel),
            2 => Ok(Self::RpcWorker),
            3 => Ok(Self::ForkChildRpcWorker),
            other => Err(WireError::UnknownRole(other)),
        }
    }
}

/// Binary wire decoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    ShortBuffer { expected: usize, actual: usize },
    BadMagic(u32),
    UnsupportedVersion(u16),
    UnknownOpcode(u16),
    UnknownRole(u32),
    PayloadTooLarge(u32),
    MalformedPayload(&'static str),
    InvalidUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortBuffer { expected, actual } => {
                write!(f, "short wire buffer: expected {expected}, got {actual}")
            }
            Self::BadMagic(m) => write!(f, "bad wire magic: 0x{m:08x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version: {v}"),
            Self::UnknownOpcode(op) => write!(f, "unknown wire opcode: {op}"),
            Self::UnknownRole(role) => write!(f, "unknown client role: {role}"),
            Self::PayloadTooLarge(n) => write!(f, "wire payload too large: {n} bytes"),
            Self::MalformedPayload(msg) => write!(f, "malformed wire payload: {msg}"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in wire payload"),
        }
    }
}

impl std::error::Error for WireError {}

/// 44-byte little-endian request header (`SimdiskReqHdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimdiskReqHdr {
    pub magic: u32,
    pub version: u16,
    pub opcode: u16,
    pub flags: u32,
    pub req_id: u64,
    pub pid: u32,
    pub fd_arg: i32,
    pub offset_arg: i64,
    pub payload_len: u32,
    pub reserved: u32,
}

impl SimdiskReqHdr {
    /// Constructs a new request header with canonical magic and version.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        opcode: WireOpcode,
        flags: u32,
        req_id: u64,
        pid: u32,
        fd_arg: i32,
        offset_arg: i64,
        payload_len: u32,
        reserved: u32,
    ) -> Self {
        Self {
            magic: SIMDISK_WIRE_MAGIC,
            version: SIMDISK_WIRE_VERSION,
            opcode: opcode as u16,
            flags,
            req_id,
            pid,
            fd_arg,
            offset_arg,
            payload_len,
            reserved,
        }
    }

    pub fn opcode(&self) -> Result<WireOpcode, WireError> {
        WireOpcode::try_from(self.opcode)
    }

    pub fn encode(&self) -> [u8; SIMDISK_REQ_HDR_LEN] {
        let mut out = [0u8; SIMDISK_REQ_HDR_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.opcode.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..20].copy_from_slice(&self.req_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.pid.to_le_bytes());
        out[24..28].copy_from_slice(&self.fd_arg.to_le_bytes());
        out[28..36].copy_from_slice(&self.offset_arg.to_le_bytes());
        out[36..40].copy_from_slice(&self.payload_len.to_le_bytes());
        out[40..44].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < SIMDISK_REQ_HDR_LEN {
            return Err(WireError::ShortBuffer {
                expected: SIMDISK_REQ_HDR_LEN,
                actual: buf.len(),
            });
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != SIMDISK_WIRE_MAGIC {
            return Err(WireError::BadMagic(magic));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != SIMDISK_WIRE_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let opcode = u16::from_le_bytes([buf[6], buf[7]]);
        let _ = WireOpcode::try_from(opcode)?;
        let flags = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let req_id = u64::from_le_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]);
        let pid = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let fd_arg = i32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let offset_arg = i64::from_le_bytes([
            buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
        ]);
        let payload_len = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]);
        let reserved = u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]);
        if payload_len as usize > SIMDISK_MAX_CHUNK_BYTES {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            magic,
            version,
            opcode,
            flags,
            req_id,
            pid,
            fd_arg,
            offset_arg,
            payload_len,
            reserved,
        })
    }
}

/// 40-byte little-endian response header (`SimdiskRespHdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimdiskRespHdr {
    pub magic: u32,
    pub err_no: i32,
    pub req_id: u64,
    pub ret_val: i64,
    pub inode: u64,
    pub payload_len: u32,
    pub reserved: u32,
}

impl SimdiskRespHdr {
    pub fn ok(req_id: u64, ret_val: i64, inode: u64, payload_len: u32, reserved: u32) -> Self {
        Self {
            magic: SIMDISK_WIRE_MAGIC,
            err_no: 0,
            req_id,
            ret_val,
            inode,
            payload_len,
            reserved,
        }
    }

    pub fn err(req_id: u64, err_no: i32) -> Self {
        Self {
            magic: SIMDISK_WIRE_MAGIC,
            err_no,
            req_id,
            ret_val: -1,
            inode: 0,
            payload_len: 0,
            reserved: 0,
        }
    }

    pub fn encode(&self) -> [u8; SIMDISK_RESP_HDR_LEN] {
        let mut out = [0u8; SIMDISK_RESP_HDR_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.err_no.to_le_bytes());
        out[8..16].copy_from_slice(&self.req_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.ret_val.to_le_bytes());
        out[24..32].copy_from_slice(&self.inode.to_le_bytes());
        out[32..36].copy_from_slice(&self.payload_len.to_le_bytes());
        out[36..40].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < SIMDISK_RESP_HDR_LEN {
            return Err(WireError::ShortBuffer {
                expected: SIMDISK_RESP_HDR_LEN,
                actual: buf.len(),
            });
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != SIMDISK_WIRE_MAGIC {
            return Err(WireError::BadMagic(magic));
        }
        let err_no = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let req_id = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let ret_val = i64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let inode = u64::from_le_bytes([
            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
        ]);
        let payload_len = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let reserved = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]);
        if payload_len as usize > SIMDISK_MAX_CHUNK_BYTES {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            magic,
            err_no,
            req_id,
            ret_val,
            inode,
            payload_len,
            reserved,
        })
    }
}

/// 24-byte packed LE stat payload returned by `STAT` and `FSTAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimdiskWireStat {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub size: u64,
}

impl SimdiskWireStat {
    pub fn encode(&self) -> [u8; SIMDISK_STAT_PAYLOAD_LEN] {
        let mut out = [0u8; SIMDISK_STAT_PAYLOAD_LEN];
        out[0..8].copy_from_slice(&self.ino.to_le_bytes());
        out[8..12].copy_from_slice(&self.mode.to_le_bytes());
        out[12..16].copy_from_slice(&self.nlink.to_le_bytes());
        out[16..24].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != SIMDISK_STAT_PAYLOAD_LEN {
            return Err(WireError::ShortBuffer {
                expected: SIMDISK_STAT_PAYLOAD_LEN,
                actual: buf.len(),
            });
        }
        Ok(Self {
            ino: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            mode: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            nlink: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            size: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
        })
    }
}

/// Single directory entry in a `READDIR` response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimdiskWireDirent {
    pub ino: u64,
    pub is_dir: bool,
    pub name: String,
}

/// Encodes `RENAME` payload: `u32_le old_len + old_bytes + u32_le new_len + new_bytes`.
pub fn encode_rename_payload(old_path: &str, new_path: &str) -> Vec<u8> {
    let old_b = old_path.as_bytes();
    let new_b = new_path.as_bytes();
    let mut out = Vec::with_capacity(8 + old_b.len() + new_b.len());
    out.extend_from_slice(&(old_b.len() as u32).to_le_bytes());
    out.extend_from_slice(old_b);
    out.extend_from_slice(&(new_b.len() as u32).to_le_bytes());
    out.extend_from_slice(new_b);
    out
}

/// Decodes `RENAME` payload into `(old_path, new_path)`.
pub fn decode_rename_payload(payload: &[u8]) -> Result<(String, String), WireError> {
    if payload.len() < 4 {
        return Err(WireError::MalformedPayload("rename missing old_len"));
    }
    let old_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let old_end = 4usize
        .checked_add(old_len)
        .ok_or(WireError::MalformedPayload("rename old_len overflow"))?;
    if payload.len() < old_end + 4 {
        return Err(WireError::MalformedPayload(
            "rename truncated before new_len",
        ));
    }
    let old_path = std::str::from_utf8(&payload[4..old_end]).map_err(|_| WireError::InvalidUtf8)?;
    let new_len = u32::from_le_bytes([
        payload[old_end],
        payload[old_end + 1],
        payload[old_end + 2],
        payload[old_end + 3],
    ]) as usize;
    let new_start = old_end + 4;
    let new_end = new_start
        .checked_add(new_len)
        .ok_or(WireError::MalformedPayload("rename new_len overflow"))?;
    if payload.len() != new_end {
        return Err(WireError::MalformedPayload("rename length mismatch"));
    }
    let new_path =
        std::str::from_utf8(&payload[new_start..new_end]).map_err(|_| WireError::InvalidUtf8)?;
    Ok((old_path.to_owned(), new_path.to_owned()))
}

/// Encodes `READDIR` payload: `u32_le count` + repeated `(u64_le ino, u8 is_dir, u16_le name_len, name_bytes)`.
pub fn encode_readdir_payload(entries: &[SimdiskWireDirent]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + entries.len() * 24);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        let name_b = entry.name.as_bytes();
        out.extend_from_slice(&entry.ino.to_le_bytes());
        out.push(u8::from(entry.is_dir));
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(name_b);
    }
    out
}

/// Decodes `READDIR` payload into a vector of [`SimdiskWireDirent`].
pub fn decode_readdir_payload(payload: &[u8]) -> Result<Vec<SimdiskWireDirent>, WireError> {
    if payload.len() < 4 {
        return Err(WireError::MalformedPayload("readdir missing count"));
    }
    let count = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let mut pos = 4usize;
    let mut entries = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        if payload.len() < pos + 11 {
            return Err(WireError::MalformedPayload(
                "readdir entry header truncated",
            ));
        }
        let ino = u64::from_le_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
            payload[pos + 4],
            payload[pos + 5],
            payload[pos + 6],
            payload[pos + 7],
        ]);
        let is_dir = payload[pos + 8] != 0;
        let name_len = u16::from_le_bytes([payload[pos + 9], payload[pos + 10]]) as usize;
        pos += 11;
        if payload.len() < pos + name_len {
            return Err(WireError::MalformedPayload("readdir entry name truncated"));
        }
        let name = std::str::from_utf8(&payload[pos..pos + name_len])
            .map_err(|_| WireError::InvalidUtf8)?;
        pos += name_len;
        entries.push(SimdiskWireDirent {
            ino,
            is_dir,
            name: name.to_owned(),
        });
    }
    if pos != payload.len() {
        return Err(WireError::MalformedPayload("readdir trailing bytes"));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_hdr_round_trip() {
        let hdr = SimdiskReqHdr::new(
            WireOpcode::Write,
            SIMDISK_IO_AT_OFFSET,
            42,
            1001,
            7,
            512,
            16,
            0,
        );
        let bytes = hdr.encode();
        assert_eq!(bytes.len(), 44);
        assert_eq!(SimdiskReqHdr::decode(&bytes).unwrap(), hdr);
    }

    #[test]
    fn resp_hdr_round_trip() {
        let hdr = SimdiskRespHdr::ok(42, 16, 9, 0, 1);
        let bytes = hdr.encode();
        assert_eq!(bytes.len(), 40);
        assert_eq!(SimdiskRespHdr::decode(&bytes).unwrap(), hdr);
    }

    #[test]
    fn stat_and_payloads_round_trip() {
        let st = SimdiskWireStat {
            ino: 7,
            mode: 0o100644,
            nlink: 2,
            size: 1234,
        };
        let sb = st.encode();
        assert_eq!(sb.len(), 24);
        assert_eq!(SimdiskWireStat::decode(&sb).unwrap(), st);

        let ren = encode_rename_payload("tmp/a.tmp", "dir/b.dat");
        assert_eq!(
            decode_rename_payload(&ren).unwrap(),
            ("tmp/a.tmp".to_owned(), "dir/b.dat".to_owned())
        );

        let ents = vec![
            SimdiskWireDirent {
                ino: 1,
                is_dir: true,
                name: ".".to_owned(),
            },
            SimdiskWireDirent {
                ino: 2,
                is_dir: false,
                name: "file.bin".to_owned(),
            },
        ];
        let eb = encode_readdir_payload(&ents);
        assert_eq!(decode_readdir_payload(&eb).unwrap(), ents);
    }
}
