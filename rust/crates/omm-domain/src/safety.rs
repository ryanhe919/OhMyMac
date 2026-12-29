//! 提供 macOS 路径删除安全校验策略与权限判定能力。

use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::sync::OnceLock;

use crate::error::DomainError;
use crate::safety_ai::is_protected_ai_user_dir;
use crate::safety_home::{
    check_home_protected, check_scan_root_home_protected, lexical_normalize_lower,
};

const RESERVED_MACOS_VOLUME_NAMES: &[&str] = &[
    // 禁止作为用户扫描目标的 APFS 系统保留卷名称集合
    "vm",
    "preboot",
    "recovery",
    "update",
    "xarts",
    "iscpreboot",
    "hardware",
    "basesystem",
    "macos base system",
];

const SCAN_ROOT_EXTRA_PREFIXES: &[&str] = &[
    // 扫描根目录额外禁止的系统包管理、系统偏好与特权启动项目录前缀列表
    "/opt/homebrew/",
    "/library/preferences/",
    "/library/launchagents/",
    "/library/launchdaemons/",
    "/library/privilegedhelpertools/",
];

/// 判断挂载卷名称是否属于 APFS 或 macOS 系统保留卷名。
pub fn is_reserved_macos_volume_name(name: &str) -> bool {
    RESERVED_MACOS_VOLUME_NAMES.contains(&name.trim().to_ascii_lowercase().as_str())
}

/// 定义判断路径是否允许进入删除或移入废纸篓流程的安全防护契约。
pub trait SafetyGuard: Send + Sync {
    /// 校验目标路径是否符合可移除安全策略。
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError>;
}

/// 提供默认 macOS 系统目录、敏感凭据及自身应用包的删除安全防护。
#[derive(Debug, Default, Clone)]
pub struct MacOsSafetyGuard;

impl MacOsSafetyGuard {
    const PROTECTED_EXACT: &'static [&'static str] = &[
        // 禁止删除的系统与核心根目录精确路径列表
        "/",
        "/applications",
        "/applications/utilities",
        "/library",
        "/library/application support",
        "/library/caches",
        "/library/launchagents",
        "/library/launchdaemons",
        "/library/preferences",
        "/library/privilegedhelpertools",
        "/system",
        "/system/applications",
        "/system/library",
        "/users",
        "/volumes",
        "/bin",
        "/sbin",
        "/usr",
        "/usr/local",
        "/etc",
        "/var",
        "/dev",
        "/private",
        "/private/etc",
        "/private/var",
        "/opt",
        "/opt/homebrew",
        "/opt/homebrew/bin",
        "/opt/homebrew/cellar",
        "/opt/homebrew/caskroom",
    ];

    const PROTECTED_PREFIXES: &'static [&'static str] = &[
        // 禁止删除的系统受保护目录前缀列表
        "/system/",
        "/bin/",
        "/sbin/",
        "/dev/",
        "/etc/",
        "/var/",
        "/private/etc/",
        "/private/var/db/",
        "/private/var/root/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/library/apple/",
        "/library/extensions/",
        "/library/application support/com.apple.tcc/",
        "/opt/homebrew/bin/",
    ];

    /// 校验规整后的路径是否命中系统级、用户级或自身应用包保护名单（供粉碎器等严格守卫复用）。
    pub fn check_protected_path(candidate: &Path) -> Result<(), DomainError> {
        Self.check_normalized(candidate)?;
        if Self::is_self_bundle(candidate) {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "cannot modify running OhMyMac application bundle".to_string(),
            });
        }
        Ok(())
    }

    /// 校验规范化扫描根目录是否避开系统核心目录、受保护资源库、敏感凭据、`.git` 与 AI 用户数据目录。
    pub fn validate_scan_root(
        canonical: &Path,
        guard: &dyn SafetyGuard,
    ) -> Result<(), DomainError> {
        let normalized = lexical_normalize_lower(canonical);
        let with_slash = if normalized == "/" {
            "/".to_string()
        } else {
            format!("{normalized}/")
        };

        if Self::PROTECTED_EXACT.contains(&normalized.as_str())
            || Self::PROTECTED_PREFIXES
                .iter()
                .chain(SCAN_ROOT_EXTRA_PREFIXES.iter())
                .any(|prefix| normalized.starts_with(prefix) || with_slash.starts_with(prefix))
        {
            return Err(DomainError::ProtectedPath {
                path: canonical.to_path_buf(),
                reason: "protected system, Applications, Library, or SIP root cannot be scanned"
                    .to_string(),
            });
        }

        if canonical
            .components()
            .any(|c| matches!(c, Component::Normal(name) if name == ".git"))
        {
            return Err(DomainError::ProtectedPath {
                path: canonical.to_path_buf(),
                reason: "git metadata directory cannot be scanned".to_string(),
            });
        }

        if is_protected_ai_user_dir(canonical) {
            return Err(DomainError::ProtectedPath {
                path: canonical.to_path_buf(),
                reason: "protected AI user configuration or conversation directory is blocked"
                    .to_string(),
            });
        }

        check_scan_root_home_protected(canonical, &normalized, &with_slash)?;
        let probe = canonical.join(".ohmymac_scan_probe");
        guard.validate_removable(&probe)
    }

    /// 校验规整后的路径是否命中系统级或用户级保护名单。
    fn check_normalized(&self, candidate: &Path) -> Result<(), DomainError> {
        let normalized = lexical_normalize_lower(candidate);
        let with_slash = if normalized == "/" {
            "/".to_string()
        } else {
            format!("{normalized}/")
        };

        if Self::PROTECTED_EXACT.contains(&normalized.as_str()) {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "critical macOS root directory".to_string(),
            });
        }

        for prefix in Self::PROTECTED_PREFIXES {
            if normalized.starts_with(prefix) || with_slash.starts_with(prefix) {
                return Err(DomainError::ProtectedPath {
                    path: candidate.to_path_buf(),
                    reason: format!("protected macOS system prefix ({prefix})"),
                });
            }
        }

        check_home_protected(candidate, &normalized, &with_slash)
    }

    /// 校验符号链接及其父级规范路径是否指向受保护位置。
    fn validate_symlink_targets(&self, path: &Path) -> Result<(), DomainError> {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            if canonical != path {
                self.check_normalized(&canonical)
                    .map_err(|_| DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: format!(
                            "symlink resolves to protected macOS system path ({})",
                            canonical.display()
                        ),
                    })?;
                if Self::is_self_bundle(&canonical) {
                    return Err(DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: "symlink resolves to running OhMyMac application bundle"
                            .to_string(),
                    });
                }
            }
            return Ok(());
        }

        if let Ok(link_target) = std::fs::read_link(path) {
            let resolved = if link_target.is_absolute() {
                link_target
            } else {
                path.parent().unwrap_or(Path::new("/")).join(link_target)
            };
            self.check_normalized(&resolved)
                .map_err(|_| DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: format!(
                        "symlink points to protected macOS system path ({})",
                        resolved.display()
                    ),
                })?;
            return Ok(());
        }

        if let (Some(parent), Some(leaf)) = (path.parent(), path.file_name())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
            let candidate = canon_parent.join(leaf);
            if candidate != path {
                self.check_normalized(&candidate)
                    .map_err(|_| DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: format!(
                            "parent symlink resolves to protected path ({})",
                            candidate.display()
                        ),
                    })?;
            }
        }

        Ok(())
    }

    /// 判断删除目标路径时是否通常需要管理员权限。
    pub fn requires_admin(path: &Path) -> bool {
        let raw = path.to_string_lossy();
        if raw.starts_with("/Library/PrivilegedHelperTools/")
            || raw.starts_with("/Library/LaunchDaemons/")
            || raw.starts_with("/Library/Extensions/")
        {
            return true;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.uid() == 0
            && raw.starts_with("/Library/")
        {
            return true;
        }
        false
    }

    /// 按进程级缓存的小写自身应用包路径大小写不敏感地判断候选路径是否命中自身应用包。
    fn is_self_bundle(candidate: &Path) -> bool {
        static SELF_BUNDLE_LOWER: OnceLock<Option<String>> = OnceLock::new();
        let Some(bundle_lower) = SELF_BUNDLE_LOWER
            .get_or_init(|| {
                let exe = std::env::current_exe().ok()?;
                for ancestor in exe.ancestors() {
                    if ancestor
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
                    {
                        return Some(lexical_normalize_lower(ancestor));
                    }
                }
                None
            })
            .as_deref()
        else {
            return false;
        };
        let cand_lower = lexical_normalize_lower(candidate);
        cand_lower == bundle_lower || cand_lower.starts_with(&format!("{bundle_lower}/"))
    }
}

impl SafetyGuard for MacOsSafetyGuard {
    /// 综合校验目标路径的合法性、目录遍历风险、保护名单及符号链接指向。
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError> {
        let raw = path.to_string_lossy();
        if raw.trim().is_empty() {
            return Err(DomainError::InvalidArgument(
                "path must not be empty".to_string(),
            ));
        }
        if !path.is_absolute() {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "only absolute paths may be evaluated for removal".to_string(),
            });
        }

        if raw.split('/').any(|seg| seg == "." || seg == "..")
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "path traversal (. or ..) is not allowed".to_string(),
            });
        }

        if path
            .components()
            .any(|c| matches!(c, Component::Normal(name) if name == ".git"))
        {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "git repository metadata (.git) is protected".to_string(),
            });
        }

        self.check_normalized(path)?;

        if Self::is_self_bundle(path) {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "cannot remove running OhMyMac application bundle".to_string(),
            });
        }

        self.validate_symlink_targets(path)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// 验证安全防护会拦截系统根目录、路径遍历及仓库元数据目录。
    #[test]
    fn safety_guard_blocks_system_and_root_paths() {
        let guard = MacOsSafetyGuard;
        assert!(guard.validate_removable(Path::new("/")).is_err());
        assert!(
            guard
                .validate_removable(Path::new("/System/Applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new(
                    "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"
                ))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Applications"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Applications/../System/Applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("relative/path"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/tmp/foo/../bar"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/project/.git"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/project/.git/objects"))
                .is_err()
        );
    }

    /// 验证安全防护会拦截用户顶层目录与敏感凭据路径并放行普通子文件。
    #[test]
    fn safety_guard_blocks_top_level_user_dirs_and_credentials() {
        let guard = MacOsSafetyGuard;
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            assert!(guard.validate_removable(&home).is_err());
            assert!(guard.validate_removable(&home.join("Documents")).is_err());
            assert!(guard.validate_removable(&home.join("Downloads")).is_err());
            assert!(guard.validate_removable(&home.join(".ssh")).is_err());
            assert!(
                guard
                    .validate_removable(&home.join(".ssh/id_ed25519"))
                    .is_err()
            );
            assert!(
                guard
                    .validate_removable(&home.join("Library/Keychains/login.keychain-db"))
                    .is_err()
            );
            assert!(
                guard
                    .validate_removable(&home.join("Downloads/old-installer.dmg"))
                    .is_ok()
            );
            assert!(
                guard
                    .validate_removable(&home.join("Documents/copy.pdf"))
                    .is_ok()
            );
        }
    }

    /// 验证安全防护会拦截用户资源库下的顶层标准目录。
    #[test]
    fn safety_guard_blocks_top_level_library_subdirs() {
        let guard = MacOsSafetyGuard;
        if let Some(home) = std::env::var_os("HOME") {
            let caches = PathBuf::from(&home).join("Library/Caches");
            assert!(guard.validate_removable(&caches).is_err());
            let app_support = PathBuf::from(&home).join("Library/Application Support");
            assert!(guard.validate_removable(&app_support).is_err());
            let mobile_docs = PathBuf::from(&home).join("Library/Mobile Documents");
            assert!(guard.validate_removable(&mobile_docs).is_err());
            let cloud_storage = PathBuf::from(&home).join("Library/CloudStorage");
            assert!(guard.validate_removable(&cloud_storage).is_err());
            let ohmymac_dir = PathBuf::from(&home).join("Library/Application Support/OhMyMac");
            assert!(guard.validate_removable(&ohmymac_dir).is_err());
            let ohmymac_rules = PathBuf::from(&home)
                .join("Library/Application Support/OhMyMac/protection/rules-active.json");
            assert!(guard.validate_removable(&ohmymac_rules).is_err());
            assert!(
                guard
                    .validate_removable(
                        &PathBuf::from(&home)
                            .join("Library/Mobile Documents/com~apple~CloudDocs/file.pdf")
                    )
                    .is_ok()
            );
        }
    }

    /// 验证系统内置浏览器符号链接会被识别并拦截删除。
    #[test]
    fn safety_guard_blocks_cryptex_safari_symlink_if_present() {
        let safari = Path::new("/Applications/Safari.app");
        if safari.exists() {
            let guard = MacOsSafetyGuard;
            assert!(
                guard.validate_removable(safari).is_err(),
                "/Applications/Safari.app resolves to Cryptex system volume and must be protected"
            );
        }
    }

    /// 验证安全防护放行普通用户应用包与应用专属缓存路径。
    #[test]
    fn safety_guard_allows_specific_user_app_and_cache_paths() {
        let guard = MacOsSafetyGuard;
        assert!(
            guard
                .validate_removable(Path::new("/Applications/Example.app"))
                .is_ok()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/Library/Caches/com.example.app"))
                .is_ok()
        );
    }

    /// 验证安全防护能拦截大小写变体、重复斜杠与隐藏当前目录绕过路径。
    #[test]
    fn safety_guard_blocks_case_variants_and_double_slashes() {
        let guard = MacOsSafetyGuard;
        assert!(
            guard
                .validate_removable(Path::new("/system/applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("//System/Applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/APPLICATIONS"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Applications/."))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/private/etc/hosts"))
                .is_err()
        );
        if let Some(home) = std::env::var_os("HOME") {
            let ssh = PathBuf::from(&home).join(".ssh/id_ed25519");
            assert!(guard.validate_removable(&ssh).is_err());
            let keychains = PathBuf::from(&home).join("Library/Keychains/login.keychain-db");
            assert!(guard.validate_removable(&keychains).is_err());
        }
    }

    /// 验证任意 `/Users/*/` 敏感凭据前缀与指向系统路径的悬空相对符号链接均被静态拦截。
    #[test]
    fn safety_guard_blocks_generic_users_sensitive_prefixes_and_dangling_relative_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = MacOsSafetyGuard;
        assert!(
            guard
                .validate_removable(Path::new("/Users/otheruser/.ssh/id_rsa"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/otheruser/.aws/credentials"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new(
                    "/Users/otheruser/Library/Keychains/login.keychain-db"
                ))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new(
                    "/Users/otheruser/Library/Application Support/OhMyMac/state.db"
                ))
                .is_err()
        );

        let dir = std::env::temp_dir().join(format!("omm-safety-dangling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let link = dir.join("escape_link");
        #[cfg(unix)]
        std::os::unix::fs::symlink("../../../../../../private/etc/nonexistent-target", &link)?;
        let res = guard.validate_removable(&link);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(res.is_err());
        Ok(())
    }
}
