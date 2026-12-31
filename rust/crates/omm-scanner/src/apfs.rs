//! 提供 APFS 实际磁盘占用统计与文件修改时间计算能力。

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
#[cfg(target_os = "macos")]
use std::os::macos::fs::MetadataExt as MacosMetadataExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;

const APFS_BLOCK_SIZE_BYTES: u64 = 512; // 磁盘分配块字节大小
const SECONDS_PER_DAY: i64 = 86_400; // 单日包含的秒数
const MAX_PARALLEL_TRAVERSAL_DEPTH: usize = 3; // 穿透单子目录包装层（如 .app/Contents）并扇出并行统计的最大深度
const PARALLEL_FANOUT_THRESHOLD: usize = 2; // 触发 Rayon 并行扇出的最小子目录数量
#[cfg(target_os = "macos")]
const SF_DATALESS_FLAG: u32 = 0x4000_0000; // macOS iCloud 与 FileProvider 仅云端占位文件标志位
#[cfg(target_os = "macos")]
const UF_COMPRESSED_FLAG: u32 = 0x0000_0020; // macOS APFS 内联压缩文件标志位
#[cfg(target_os = "macos")]
const INLINE_COMPRESSED_MAX_BYTES: u64 = 4_096; // 内联压缩小文件保留逻辑长度的最大上限

/// 描述路径实际物理磁盘占用统计与受限目录计数结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsageResult {
    /// 实际占用的物理磁盘字节数。
    pub bytes: u64,
    /// 遍历过程中因权限受限而跳过的目录数。
    pub restricted_dirs: u32,
}

/// 在目录大小统计中按需去重多硬链接文件的共享 inode 记录表（仅 `nlink > 1` 时加锁）。
#[derive(Default)]
struct HardlinkDeduplicator {
    seen: Mutex<HashSet<(u64, u64)>>,
}

impl HardlinkDeduplicator {
    /// 校验常规文件是否应计入物理磁盘占用，多硬链接仅首次出现返回 `true`。
    fn claim_file(&self, meta: &fs::Metadata) -> bool {
        if meta.nlink() <= 1 {
            return true;
        }
        let mut guard = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert((meta.dev(), meta.ino()))
    }
}

/// 计算目标文件或目录的实际物理磁盘占用并统计权限受限目录数量（支持穿透 `.app/Contents` 多核并行与硬链接去重）。
pub fn calculate_disk_usage(path: &Path) -> DiskUsageResult {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DiskUsageResult::default();
    };
    if meta.file_type().is_symlink() {
        return DiskUsageResult {
            bytes: meta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES),
            restricted_dirs: 0,
        };
    }
    if meta.is_file() {
        return DiskUsageResult {
            bytes: file_disk_bytes(&meta),
            restricted_dirs: 0,
        };
    }
    if !meta.is_dir() {
        return DiskUsageResult::default();
    }

    let dedup = HardlinkDeduplicator::default();
    let (sub_bytes, sub_restricted) = walk_disk_usage_parallel(path, 0, &dedup);
    DiskUsageResult {
        bytes: meta
            .blocks()
            .saturating_mul(APFS_BLOCK_SIZE_BYTES)
            .saturating_add(sub_bytes),
        restricted_dirs: sub_restricted,
    }
}

/// 在浅层深度穿透单子目录包装层并按子目录扇出并行统计磁盘占用与受限目录数。
fn walk_disk_usage_parallel(dir: &Path, depth: usize, dedup: &HardlinkDeduplicator) -> (u64, u32) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            return (0, u32::from(err.kind() == ErrorKind::PermissionDenied));
        }
    };

    let mut immediate_bytes: u64 = 0;
    let mut subdirs: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            immediate_bytes = immediate_bytes
                .saturating_add(cmeta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES));
        } else if cmeta.is_dir() {
            immediate_bytes = immediate_bytes
                .saturating_add(cmeta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES));
            subdirs.push(child);
        } else if cmeta.is_file() && dedup.claim_file(&cmeta) {
            immediate_bytes = immediate_bytes.saturating_add(file_disk_bytes(&cmeta));
        }
    }

    let (sub_bytes, sub_restricted) = if subdirs.len() >= PARALLEL_FANOUT_THRESHOLD {
        subdirs
            .par_iter()
            .map(|sub| {
                if depth + 1 < MAX_PARALLEL_TRAVERSAL_DEPTH {
                    walk_disk_usage_parallel(sub, depth + 1, dedup)
                } else {
                    walk_disk_usage_serial(sub, dedup)
                }
            })
            .reduce(
                || (0u64, 0u32),
                |(b1, r1), (b2, r2)| (b1.saturating_add(b2), r1.saturating_add(r2)),
            )
    } else {
        let mut bytes_acc: u64 = 0;
        let mut restricted_acc: u32 = 0;
        for sub in &subdirs {
            let (b, r) = if depth + 1 < MAX_PARALLEL_TRAVERSAL_DEPTH {
                walk_disk_usage_parallel(sub, depth + 1, dedup)
            } else {
                walk_disk_usage_serial(sub, dedup)
            };
            bytes_acc = bytes_acc.saturating_add(b);
            restricted_acc = restricted_acc.saturating_add(r);
        }
        (bytes_acc, restricted_acc)
    };

    (immediate_bytes.saturating_add(sub_bytes), sub_restricted)
}

/// 迭代统计单个深层子目录树的实际磁盘块占用、去重多硬链接并累计权限受限目录数。
fn walk_disk_usage_serial(root: &Path, dedup: &HardlinkDeduplicator) -> (u64, u32) {
    let mut stack = vec![root.to_path_buf()];
    let mut total_bytes: u64 = 0;
    let mut restricted: u32 = 0;

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    restricted = restricted.saturating_add(1);
                }
                continue;
            }
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(cmeta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if cmeta.file_type().is_symlink() {
                total_bytes = total_bytes
                    .saturating_add(cmeta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES));
            } else if cmeta.is_dir() {
                total_bytes = total_bytes
                    .saturating_add(cmeta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES));
                stack.push(child);
            } else if cmeta.is_file() && dedup.claim_file(&cmeta) {
                total_bytes = total_bytes.saturating_add(file_disk_bytes(&cmeta));
            }
        }
    }
    (total_bytes, restricted)
}

/// 读取文件最近修改时间的无符号 Unix 秒级时间戳。
pub fn file_mtime_epoch(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.mtime();
    u64::try_from(mtime).ok().filter(|&secs| secs > 0)
}

/// 判断文件元数据是否标记为 macOS 仅云端无本地块占位文件（`SF_DATALESS`）。
pub fn is_dataless_file(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        (meta.st_flags() & SF_DATALESS_FLAG) != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

/// 计算单个文件元信息对应的真实物理磁盘占用字节数，避免将仅云端占位或稀疏文件虚报为逻辑大小。
pub fn file_disk_bytes(meta: &fs::Metadata) -> u64 {
    if is_dataless_file(meta) {
        return 0;
    }
    let allocated = meta.blocks().saturating_mul(APFS_BLOCK_SIZE_BYTES);
    if allocated > 0 {
        return allocated;
    }
    #[cfg(target_os = "macos")]
    {
        if (meta.st_flags() & UF_COMPRESSED_FLAG) != 0 && meta.len() <= INLINE_COMPRESSED_MAX_BYTES
        {
            return meta.len();
        }
    }
    0
}

/// 获取当前系统时间的 Unix 秒级时间戳。
pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 读取目标路径自身的最近修改时间 Unix 秒级时间戳。
pub fn mtime_epoch_secs(path: &Path) -> Option<i64> {
    let meta = fs::symlink_metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let duration = modified.duration_since(UNIX_EPOCH).ok()?;
    Some(duration.as_secs() as i64)
}

/// 计算两个 Unix 秒级时间戳之间相隔的完整天数。
pub fn days_since(epoch_secs: i64, now_secs: i64) -> u32 {
    if now_secs <= epoch_secs {
        return 0;
    }
    ((now_secs - epoch_secs) / SECONDS_PER_DAY) as u32
}

/// 计算路径在不跟随符号链接条件下的总物理磁盘占用字节数（支持多核穿透并行与硬链接去重）。
pub fn calculate_path_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return file_disk_bytes(&meta);
    }
    if !meta.is_dir() {
        return 0;
    }

    let dedup = HardlinkDeduplicator::default();
    calculate_dir_size_parallel(path, 0, &dedup)
}

/// 在浅层深度穿透单子目录包装层并扇出并行计算常规文件的真实磁盘占用字节数。
fn calculate_dir_size_parallel(dir: &Path, depth: usize, dedup: &HardlinkDeduplicator) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };

    let mut immediate_files_bytes: u64 = 0;
    let mut subdirs: Vec<PathBuf> = Vec::new();

    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            continue;
        }
        if cmeta.is_file() {
            if dedup.claim_file(&cmeta) {
                immediate_files_bytes =
                    immediate_files_bytes.saturating_add(file_disk_bytes(&cmeta));
            }
        } else if cmeta.is_dir() {
            subdirs.push(child);
        }
    }

    let subdir_bytes: u64 = if subdirs.len() >= PARALLEL_FANOUT_THRESHOLD {
        subdirs
            .par_iter()
            .map(|sub| {
                if depth + 1 < MAX_PARALLEL_TRAVERSAL_DEPTH {
                    calculate_dir_size_parallel(sub, depth + 1, dedup)
                } else {
                    calculate_dir_size_iterative(sub, dedup)
                }
            })
            .sum()
    } else {
        subdirs
            .iter()
            .map(|sub| {
                if depth + 1 < MAX_PARALLEL_TRAVERSAL_DEPTH {
                    calculate_dir_size_parallel(sub, depth + 1, dedup)
                } else {
                    calculate_dir_size_iterative(sub, dedup)
                }
            })
            .sum()
    };

    immediate_files_bytes.saturating_add(subdir_bytes)
}

/// 统计单个深层目录树内全部常规文件的物理磁盘占用字节数并去重多硬链接。
fn calculate_dir_size_iterative(root: &Path, dedup: &HardlinkDeduplicator) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                if dedup.claim_file(&meta) {
                    total = total.saturating_add(file_disk_bytes(&meta));
                }
            } else if meta.is_dir() {
                stack.push(child);
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// 验证路径大小统计会汇总嵌套文件占用并跳过符号链接。
    #[test]
    fn calculate_path_size_sums_nested_files_and_skips_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sub = tmp.path().join("nested");
        fs::create_dir_all(&sub)?;

        let f1 = tmp.path().join("a.bin");
        let mut file1 = fs::File::create(&f1)?;
        file1.write_all(&vec![42u8; 8192])?;

        let f2 = sub.join("b.bin");
        let mut file2 = fs::File::create(&f2)?;
        file2.write_all(&vec![7u8; 16384])?;

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&f2, tmp.path().join("link.bin"));
        }

        let size = calculate_path_size_bytes(tmp.path());
        assert!(size >= 8192 + 16384);
        assert!(size < 8192 + 16384 * 2);
        Ok(())
    }

    /// 验证零块稀疏文件不会被误报为完整逻辑字节占用。
    #[test]
    fn sparse_zero_block_file_reports_zero_physical_bytes() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let sparse = tmp.path().join("sparse.img");
        let file = fs::File::create(&sparse)?;
        file.set_len(1024 * 1024)?;
        drop(file);

        let meta = fs::symlink_metadata(&sparse)?;
        assert_eq!(meta.len(), 1024 * 1024);
        assert_eq!(file_disk_bytes(&meta), 0);
        Ok(())
    }
}
