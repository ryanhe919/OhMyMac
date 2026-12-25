//! 提供 macOS 路径删除安全校验策略与权限判定能力。

use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::error::DomainError;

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

    const PROTECTED_HOME_SUBDIRS: &'static [&'static str] = &[
        // 禁止整目录删除的用户主目录与顶层资源库子目录列表
        "",
        "applications",
        "desktop",
        "documents",
        "downloads",
        "pictures",
        "movies",
        "music",
        "public",
        "library",
        "library/application scripts",
        "library/application support",
        "library/application support/ohmymac",
        "library/caches",
        "library/containers",
        "library/cookies",
        "library/group containers",
        "library/httpstorages",
        "library/keychains",
        "library/launchagents",
        "library/logs",
        "library/mobile documents",
        "library/cloudstorage",
        "library/preferences",
        "library/saved application state",
        "library/webkit",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
    ];

    const PROTECTED_HOME_PREFIXES: &'static [&'static str] = &[
        // 禁止删除的用户敏感凭据与自身安全配置目录前缀列表
        "library/application support/ohmymac/",
        "library/keychains/",
        ".ssh/",
        ".gnupg/",
        ".aws/",
        ".kube/",
    ];

    /// 将路径规整为折叠斜杠后的小写标准表示。
    fn lexical_normalize_lower(candidate: &Path) -> String {
        let raw = candidate.to_string_lossy();
        let mut collapsed = String::with_capacity(raw.len());
        let mut prev_slash = false;
        for ch in raw.chars() {
            if ch == '/' {
                if !prev_slash {
                    collapsed.push('/');
                }
                prev_slash = true;
            } else {
                collapsed.push(ch.to_ascii_lowercase());
                prev_slash = false;
            }
        }
        let trimmed = collapsed.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// 校验规整后的路径是否命中系统级或用户级保护名单。
    fn check_normalized(&self, candidate: &Path) -> Result<(), DomainError> {
        let normalized = Self::lexical_normalize_lower(candidate);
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

        self.check_home_protected(candidate, &normalized, &with_slash)
    }

    /// 校验目标路径是否命中用户主目录保护规则。
    fn check_home_protected(
        &self,
        candidate: &Path,
        normalized: &str,
        with_slash: &str,
    ) -> Result<(), DomainError> {
        let Some(home) = std::env::var_os("HOME") else {
            return Ok(());
        };
        let home_norm = Self::lexical_normalize_lower(&PathBuf::from(home));
        for sub in Self::PROTECTED_HOME_SUBDIRS {
            let protected = if sub.is_empty() {
                home_norm.clone()
            } else {
                format!("{home_norm}/{sub}")
            };
            if normalized == protected {
                return Err(DomainError::ProtectedPath {
                    path: candidate.to_path_buf(),
                    reason: "protected user root or top-level Library directory".to_string(),
                });
            }
        }
        for sub_prefix in Self::PROTECTED_HOME_PREFIXES {
            let protected_prefix = format!("{home_norm}/{sub_prefix}");
            if normalized.starts_with(&protected_prefix)
                || with_slash.starts_with(&protected_prefix)
            {
                return Err(DomainError::ProtectedPath {
                    path: candidate.to_path_buf(),
                    reason: format!("protected sensitive user directory ({sub_prefix})"),
                });
            }
        }
        Ok(())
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

    /// 判断路径是否位于当前运行中的自身应用包内。
    fn is_self_bundle(candidate: &Path) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        for ancestor in exe.ancestors() {
            if ancestor
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
            {
                if candidate == ancestor || candidate.starts_with(ancestor) {
                    return true;
                }
                break;
            }
        }
        false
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
}
