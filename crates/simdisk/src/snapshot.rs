// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Durable filesystem snapshot materialisation and SHA-256 inventory generation.

use crate::model::{Inode, InodeId, NodeDiskState, ROOT_INODE};
use dst_schema::DurableFileEntry;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Returns `<snapshots_root>/<node_id>/crash_<crash_id>`.
pub fn crash_snapshot_dir(snapshots_root: &Path, node_id: &str, crash_id: u32) -> PathBuf {
    snapshots_root
        .join(node_id)
        .join(format!("crash_{crash_id}"))
}

/// Returns `<snapshots_root>/<node_id>/final`.
pub fn final_snapshot_dir(snapshots_root: &Path, node_id: &str) -> PathBuf {
    snapshots_root.join(node_id).join("final")
}

/// Computes lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Computes the sorted [`DurableFileEntry`] inventory of `node` without touching disk.
pub fn durable_inventory(node: &NodeDiskState) -> Vec<DurableFileEntry> {
    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    collect_inventory(node, ROOT_INODE, "", &mut visited, &mut entries);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

fn collect_inventory(
    node: &NodeDiskState,
    dir_ino: InodeId,
    prefix: &str,
    visited: &mut BTreeSet<InodeId>,
    out: &mut Vec<DurableFileEntry>,
) {
    if !visited.insert(dir_ino) {
        return;
    }
    let Some(Inode::Dir(dir)) = node.inodes.get(&dir_ino) else {
        return;
    };
    for (name, &child_ino) in &dir.durable_entries {
        let rel_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        match node.inodes.get(&child_ino) {
            Some(Inode::Dir(_)) => {
                collect_inventory(node, child_ino, &rel_path, visited, out);
            }
            Some(Inode::File(file)) => {
                out.push(DurableFileEntry {
                    path: rel_path,
                    inode: file.ino,
                    size: file.durable_data.len() as u64,
                    sha256: sha256_hex(&file.durable_data),
                });
            }
            None => {}
        }
    }
}

/// Materialises `node`'s durable directory and file tree cleanly into `target_dir`
/// and returns its sorted [`DurableFileEntry`] inventory.
pub fn materialize_durable_tree(
    node: &NodeDiskState,
    target_dir: &Path,
) -> io::Result<Vec<DurableFileEntry>> {
    if target_dir.exists() {
        fs::remove_dir_all(target_dir)?;
    }
    fs::create_dir_all(target_dir)?;

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    materialize_dir(node, ROOT_INODE, "", target_dir, &mut visited, &mut entries)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn materialize_dir(
    node: &NodeDiskState,
    dir_ino: InodeId,
    prefix: &str,
    dir_fs_path: &Path,
    visited: &mut BTreeSet<InodeId>,
    out: &mut Vec<DurableFileEntry>,
) -> io::Result<()> {
    if !visited.insert(dir_ino) {
        return Ok(());
    }
    let Some(Inode::Dir(dir)) = node.inodes.get(&dir_ino) else {
        return Ok(());
    };
    for (name, &child_ino) in &dir.durable_entries {
        let rel_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let child_fs_path = dir_fs_path.join(name);
        match node.inodes.get(&child_ino) {
            Some(Inode::Dir(_)) => {
                fs::create_dir_all(&child_fs_path)?;
                materialize_dir(node, child_ino, &rel_path, &child_fs_path, visited, out)?;
            }
            Some(Inode::File(file)) => {
                fs::write(&child_fs_path, &file.durable_data)?;
                out.push(DurableFileEntry {
                    path: rel_path,
                    inode: file.ino,
                    size: file.durable_data.len() as u64,
                    sha256: sha256_hex(&file.durable_data),
                });
            }
            None => {}
        }
    }
    Ok(())
}
