//! 提供 0700 独占安全隔离区保险库，支持 flock 串行化、去特征加密隔离、SHA-256 校验还原与不可逆销毁。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{
    DomainError, MalwareSeverity, QuarantineActionOutcome, QuarantineEntry, normalize_sha256_hex,
    validate_quarantine_id,
};
use serde::{Deserialize, Serialize};

use crate::malware_crypto::{
    ct_eq_bytes, hex_decode, hex_decode_32, hex_encode, sha256_bytes, transform_quarantine_payload,
};
use crate::malware_fs::{AdvisoryFileLock, ensure_dir_0700_owned, verify_existing_dir_0700_owned};
use crate::path_safety::stable_short_hash;
use crate::quarantine_io::{
    MAX_QUARANTINE_FILE_BYTES, MAX_VAULT_INDEX_BYTES, RESTORE_SAFE_MODE_MASK,
    derive_per_entry_key_and_nonce, overwrite_and_unlink, read_blob_nofollow,
    read_target_regular_file_strict, write_exclusive_0600_file, write_restored_file_exclusive,
};

const DEFAULT_QUARANTINE_REL_DIR: &str = "Library/Application Support/OhMyMac/quarantine"; // 默认隔离区相对主目录路径
const VAULT_INDEX_FILENAME: &str = "index.json"; // 隔离区元信息索引文件名
const VAULT_LOCK_FILENAME: &str = ".vault.lock"; // 隔离区并发写入协调独占锁文件名
const VAULT_BLOBS_SUBDIR: &str = "blobs"; // 隔离区混淆载荷子目录名

static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(1); // 进程内隔离条目编号单调递增计数器

/// 封装移入隔离区所需的威胁上下文元信息与可选防掉包预期 SHA-256 摘要。
#[derive(Debug, Clone)]
pub struct QuarantineMetadataInput {
    /// 触发隔离的威胁规则编号。
    pub rule_id: String,
    /// 威胁展示名称。
    pub rule_name: String,
    /// 恶意软件家族分类。
    pub family: String,
    /// 威胁风险严重度。
    pub severity: MalwareSeverity,
    /// 隔离原因说明。
    pub reason: String,
    /// 可选预期明文 SHA-256 摘要，指定时隔离前执行常时间比对防止 TOCTOU 文件掉包。
    pub expected_sha256_hex: Option<String>,
}

/// 保存隔离区索引文件中的单条完整元信息与载荷解混淆密钥。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultIndexRecord {
    entry: QuarantineEntry,
    blob_filename: String,
    xor_key_hex: String,
    nonce_hex: String,
}

/// 描述持久化落盘的隔离区索引根文档结构。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultIndexDocument {
    version: u32,
    records: Vec<VaultIndexRecord>,
}

/// 封装受 `0700` 权限、独占文件锁与防符号链接校验保护的本地安全隔离区保险库。
#[derive(Debug, Clone)]
pub struct QuarantineVault {
    root_dir: PathBuf,
}

impl QuarantineVault {
    /// 基于当前用户主目录构造默认生产安全隔离区保险库实例。
    pub fn for_current_user() -> Result<Self, DomainError> {
        let home = std::env::var_os("HOME").ok_or_else(|| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "HOME environment variable is not set".to_string(),
        })?;
        Ok(Self::new(
            PathBuf::from(home).join(DEFAULT_QUARANTINE_REL_DIR),
        ))
    }

    /// 基于指定隔离区根目录构造保险库实例（便于单元测试与安全沙盒隔离）。
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    /// 返回当前隔离区根目录路径。
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回指定隔离条目在磁盘上对应的混淆载荷路径（仅在合法 ID 校验后构造）。
    pub fn blob_path_for_id(&self, entry_id: &str) -> Result<PathBuf, DomainError> {
        validate_quarantine_id(entry_id)?;
        Ok(self
            .root_dir
            .join(VAULT_BLOBS_SUBDIR)
            .join(format!("{entry_id}.qbin")))
    }

    /// 查询当前隔离区内的全部隔离条目元信息（按隔离时间倒序排列）。
    pub fn list_entries(&self) -> Result<Vec<QuarantineEntry>, DomainError> {
        if !self.root_dir.exists() {
            return Ok(Vec::new());
        }
        self.verify_existing_vault_dirs()?;
        let mut entries: Vec<QuarantineEntry> = self
            .load_index()?
            .records
            .into_iter()
            .map(|record| record.entry)
            .collect();
        entries.sort_by(|a, b| {
            b.quarantined_at_epoch_secs
                .cmp(&a.quarantined_at_epoch_secs)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(entries)
    }

    /// 在独占文件锁保护下将常规文件去特征加密写入 0700 隔离区并按 inode 校验后原子移除原文件。
    pub fn quarantine_file(
        &self,
        target_path: &Path,
        meta_input: QuarantineMetadataInput,
    ) -> Result<QuarantineEntry, DomainError> {
        let target = read_target_regular_file_strict(target_path)?;
        let actual_sha = sha256_bytes(&target.plaintext);
        if let Some(ref expected_hex) = meta_input.expected_sha256_hex {
            let normalized = normalize_sha256_hex(expected_hex)?;
            let expected_bytes = hex_decode_32(&normalized)?;
            if !ct_eq_bytes(&expected_bytes, &actual_sha) {
                return Err(DomainError::InvalidArgument(format!(
                    "target file SHA-256 changed before quarantine (refusing TOCTOU swap): {}",
                    target.resolved_path.display()
                )));
            }
        }
        self.ensure_vault_dirs()?;
        let _lock = AdvisoryFileLock::acquire(&self.root_dir.join(VAULT_LOCK_FILENAME))?;

        let sha256_hex_val = hex_encode(&actual_sha);
        let entry_id = next_quarantine_id(&sha256_hex_val);
        let (key, nonce) =
            derive_per_entry_key_and_nonce(&entry_id, &sha256_hex_val, &target.resolved_path)?;
        let obfuscated = transform_quarantine_payload(&target.plaintext, &key, &nonce);

        let blob_filename = format!("{entry_id}.qbin");
        let blob_path = self.root_dir.join(VAULT_BLOBS_SUBDIR).join(&blob_filename);
        write_exclusive_0600_file(&blob_path, &obfuscated)?;

        let file_name = target
            .resolved_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        let entry = QuarantineEntry {
            id: entry_id.clone(),
            original_path: target.resolved_path.to_string_lossy().to_string(),
            file_name,
            sha256_hex: sha256_hex_val,
            file_size_bytes: target.plaintext.len() as u64,
            original_mode: target.original_mode,
            rule_id: meta_input.rule_id,
            rule_name: meta_input.rule_name,
            family: meta_input.family,
            severity: meta_input.severity,
            reason: meta_input.reason,
            quarantined_at_epoch_secs: omm_scanner::now_epoch_secs(),
        };

        let mut doc = self.load_index()?;
        doc.version = 1;
        doc.records.push(VaultIndexRecord {
            entry: entry.clone(),
            blob_filename,
            xor_key_hex: hex_encode(&key),
            nonce_hex: hex_encode(&nonce),
        });
        if let Err(err) = self.save_index(&doc) {
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        if let Err(err) = target.unlink_verified() {
            doc.records.retain(|rec| rec.entry.id != entry_id);
            let _ = self.save_index(&doc);
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }
        Ok(entry)
    }

    /// 在独占文件锁保护下校验载荷 SHA-256 完整性并安全还原隔离文件至原路径（拒绝覆盖既有文件或符号链接且剥离 SUID 位）。
    pub fn restore_entry(&self, entry_id: &str) -> Result<QuarantineEntry, DomainError> {
        validate_quarantine_id(entry_id)?;
        self.verify_existing_vault_dirs()?;
        let _lock = AdvisoryFileLock::acquire(&self.root_dir.join(VAULT_LOCK_FILENAME))?;

        let mut doc = self.load_index()?;
        let Some(pos) = doc.records.iter().position(|r| r.entry.id == entry_id) else {
            return Err(DomainError::InvalidArgument(format!(
                "unknown quarantine entry id '{entry_id}'"
            )));
        };
        let record = doc.records[pos].clone();
        let blob_path = self.blob_path_for_id(&record.entry.id)?;
        let obfuscated = read_blob_nofollow(&blob_path, MAX_QUARANTINE_FILE_BYTES)?;

        let key = hex_decode_32(&record.xor_key_hex)?;
        let nonce_vec = hex_decode(&record.nonce_hex)?;
        let nonce: [u8; 16] = nonce_vec
            .try_into()
            .map_err(|_| DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "corrupted quarantine nonce length".to_string(),
            })?;
        let plaintext = transform_quarantine_payload(&obfuscated, &key, &nonce);

        let expected_sha = hex_decode_32(&record.entry.sha256_hex)?;
        let actual_sha = sha256_bytes(&plaintext);
        if !ct_eq_bytes(&expected_sha, &actual_sha) {
            return Err(DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "quarantine payload SHA-256 integrity mismatch; refusing restore"
                    .to_string(),
            });
        }

        let destination = PathBuf::from(&record.entry.original_path);
        let safe_mode = record.entry.original_mode & RESTORE_SAFE_MODE_MASK;
        write_restored_file_exclusive(&destination, &plaintext, safe_mode)?;

        doc.records.remove(pos);
        self.save_index(&doc)?;
        let _ = overwrite_and_unlink(&blob_path);
        Ok(record.entry)
    }

    /// 在显式确认与独占文件锁保护下零覆写并彻底销毁隔离区载荷与索引记录，未确认时严格拒绝执行。
    pub fn destroy_entry(
        &self,
        entry_id: &str,
        confirmed: bool,
    ) -> Result<QuarantineActionOutcome, DomainError> {
        if !confirmed {
            return Err(DomainError::InvalidArgument(
                "permanent quarantine destroy requires explicit confirmation (confirmed=true)"
                    .to_string(),
            ));
        }
        validate_quarantine_id(entry_id)?;
        self.verify_existing_vault_dirs()?;
        let _lock = AdvisoryFileLock::acquire(&self.root_dir.join(VAULT_LOCK_FILENAME))?;

        let mut doc = self.load_index()?;
        let Some(pos) = doc.records.iter().position(|r| r.entry.id == entry_id) else {
            return Err(DomainError::InvalidArgument(format!(
                "unknown quarantine entry id '{entry_id}'"
            )));
        };
        let record = doc.records.remove(pos);
        let blob_path = self.blob_path_for_id(&record.entry.id)?;
        overwrite_and_unlink(&blob_path)?;
        self.save_index(&doc)?;

        Ok(QuarantineActionOutcome {
            entry_id: record.entry.id,
            original_path: record.entry.original_path,
            succeeded: true,
            added_to_whitelist: false,
            error: None,
        })
    }

    /// 创建并严格校验隔离区根目录与 `blobs` 子目录均为非符号链接且满足当前用户 0700 权限。
    fn ensure_vault_dirs(&self) -> Result<(), DomainError> {
        ensure_dir_0700_owned(&self.root_dir, "quarantine")?;
        ensure_dir_0700_owned(&self.root_dir.join(VAULT_BLOBS_SUBDIR), "quarantine")
    }

    /// 校验已存在的隔离区目录未被替换为符号链接且归属当前用户并满足 0700 权限。
    fn verify_existing_vault_dirs(&self) -> Result<(), DomainError> {
        verify_existing_dir_0700_owned(&self.root_dir, "quarantine")?;
        let blobs = self.root_dir.join(VAULT_BLOBS_SUBDIR);
        if blobs.exists() {
            verify_existing_dir_0700_owned(&blobs, "quarantine")?;
        }
        Ok(())
    }

    /// 从隔离区根目录在体积上限内读取并反序列化索引文档，索引尚不存在时返回空结构。
    fn load_index(&self) -> Result<VaultIndexDocument, DomainError> {
        let index_path = self.root_dir.join(VAULT_INDEX_FILENAME);
        if !index_path.exists() {
            return Ok(VaultIndexDocument {
                version: 1,
                records: Vec::new(),
            });
        }
        let raw = read_blob_nofollow(&index_path, MAX_VAULT_INDEX_BYTES)?;
        serde_json::from_slice(&raw).map_err(|err| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to parse quarantine index: {err}"),
        })
    }

    /// 以 `0600` 暂存文件、`sync_all` 与同目录原子重命名持久化更新隔离区索引。
    fn save_index(&self, doc: &VaultIndexDocument) -> Result<(), DomainError> {
        let index_path = self.root_dir.join(VAULT_INDEX_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&index_path)
            && meta.file_type().is_symlink()
        {
            return Err(DomainError::ProtectedPath {
                path: index_path,
                reason: "quarantine index file is a symlink".to_string(),
            });
        }
        let bytes = serde_json::to_vec_pretty(doc)
            .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
        let seq = QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = self
            .root_dir
            .join(format!(".index-tmp-{}-{seq}", std::process::id()));
        write_exclusive_0600_file(&temp_path, &bytes)?;
        if let Err(source) = fs::rename(&temp_path, &index_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(DomainError::Io {
                path: index_path,
                source,
            });
        }
        Ok(())
    }
}

/// 生成进程内单调唯一且仅含安全字符的隔离区条目标识符。
fn next_quarantine_id(sha256_hex_val: &str) -> String {
    let ts = omm_scanner::now_epoch_secs().max(0) as u64;
    let seq = QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed);
    let short = stable_short_hash(sha256_hex_val);
    format!("q-{ts:010x}-{seq:04x}-{short}")
}
