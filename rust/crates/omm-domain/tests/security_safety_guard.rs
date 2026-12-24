//! 验证 macOS 路径删除安全守护对路径穿越、符号链接逃逸、系统目录及敏感用户目录的防护边界。

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use omm_domain::{DomainError, MacOsSafetyGuard, SafetyGuard};
use tempfile::TempDir;

/// 断言目标路径被安全守护判定为受保护路径并拒绝移除。
fn assert_protected(guard: &MacOsSafetyGuard, path: &Path) {
    let result = guard.validate_removable(path);
    assert!(
        matches!(result, Err(DomainError::ProtectedPath { .. })),
        "expected ProtectedPath error for {}, got {result:?}",
        path.display()
    );
}

/// 断言符号链接逃逸路径被安全守护拦截并返回符号链接相关原因。
fn assert_symlink_protected(guard: &MacOsSafetyGuard, path: &Path) {
    match guard.validate_removable(path) {
        Err(DomainError::ProtectedPath { reason, .. }) => {
            assert!(
                reason.to_ascii_lowercase().contains("symlink"),
                "expected symlink reason for {}, got: {reason}",
                path.display()
            );
        }
        other => panic!(
            "expected ProtectedPath symlink rejection for {}, got {other:?}",
            path.display()
        ),
    }
}

/// 创建规范路径位于非受保护临时目录下的测试目录。
fn create_canonical_temp_dir() -> (TempDir, PathBuf) {
    let Ok(dir) = tempfile::tempdir() else {
        panic!("failed to create temporary directory");
    };
    let Ok(canonical) = fs::canonicalize(dir.path()) else {
        panic!("failed to canonicalize temporary directory");
    };
    (dir, canonical)
}

/// 验证各类包含点号与上级跳转的路径穿越攻击均会被拦截。
#[test]
fn blocks_path_traversal_attacks() {
    let guard = MacOsSafetyGuard;
    let traversal_cases = [
        "/Applications/../System/Library",
        "/tmp/../../etc/passwd",
        "/Users/example/Documents/../../etc/hosts",
        "/Applications/.",
        "/Users/example/./Library/Caches/com.example.app",
        "/private/tmp/cache/../secret",
        "/opt/homebrew/Cellar/../../System",
    ];

    for raw in traversal_cases {
        match guard.validate_removable(Path::new(raw)) {
            Err(DomainError::ProtectedPath { reason, .. }) => {
                assert!(
                    reason.contains("traversal"),
                    "expected traversal reason for {raw}, got: {reason}"
                );
            }
            other => panic!("expected traversal rejection for {raw}, got {other:?}"),
        }
    }
}

/// 验证重复斜杠、尾随斜杠与大小写混合系统路径变体均会被拦截。
#[test]
fn blocks_slash_normalization_and_case_variants() {
    let guard = MacOsSafetyGuard;
    let variant_cases = [
        "//System/Library",
        "///System///Applications///Safari.app",
        "/System/Library/",
        "/Applications/",
        "/Applications///",
        "/SYSTEM/Library/CoreServices",
        "/SYSTEM/APPLICATIONS/Safari.app",
        "/APPLICATIONS",
        "/PRIVATE/ETC/hosts",
        "/UsR/bIn/env",
        "/LIBRARY/EXTENSIONS/Test.kext",
        "/Library/Application Support/com.apple.TCC/TCC.db",
        "/opt/homebrew/bin/brew",
        "/VAR/db/dslocal",
    ];

    for raw in variant_cases {
        assert_protected(&guard, Path::new(raw));
    }

    if Path::new("/Applications/Safari.app").exists() {
        assert_protected(&guard, Path::new("/Applications/Safari.app"));
        assert_protected(&guard, Path::new("/applications/safari.app"));
        assert_protected(&guard, Path::new("/APPLICATIONS/SAFARI.APP"));
    }
}

/// 验证临时目录内指向系统目录、内置浏览器及敏感目录的符号链接逃逸均会被拦截。
#[test]
fn blocks_symlink_escape_to_protected_targets() {
    let guard = MacOsSafetyGuard;
    let (_temp, root) = create_canonical_temp_dir();

    let benign_file = root.join("benign.txt");
    assert!(fs::write(&benign_file, b"ok").is_ok());
    assert!(guard.validate_removable(&benign_file).is_ok());

    let benign_link = root.join("benign_link");
    assert!(symlink(&benign_file, &benign_link).is_ok());
    assert!(guard.validate_removable(&benign_link).is_ok());

    let system_link = root.join("escape_system");
    assert!(symlink("/System", &system_link).is_ok());
    assert_symlink_protected(&guard, &system_link);

    let etc_link = root.join("escape_etc_hosts");
    assert!(symlink("/etc/hosts", &etc_link).is_ok());
    assert_symlink_protected(&guard, &etc_link);

    let dangling_system_link = root.join("escape_dangling_system");
    assert!(symlink("/System/Library/NonExistentProbe", &dangling_system_link).is_ok());
    assert_symlink_protected(&guard, &dangling_system_link);

    let parent_escape_child = system_link.join("NonExistentChild");
    assert_symlink_protected(&guard, &parent_escape_child);

    let relative_etc_link = root.join("escape_relative_etc");
    assert!(symlink("../../../../../../../../etc/hosts", &relative_etc_link).is_ok());
    assert_symlink_protected(&guard, &relative_etc_link);

    if Path::new("/Applications/Safari.app").exists() {
        let safari_link = root.join("escape_safari");
        assert!(symlink("/Applications/Safari.app", &safari_link).is_ok());
        assert_symlink_protected(&guard, &safari_link);
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        let ssh_link = root.join("escape_ssh");
        assert!(symlink(home_dir.join(".ssh"), &ssh_link).is_ok());
        assert_symlink_protected(&guard, &ssh_link);

        let keychains_link = root.join("escape_keychains");
        assert!(symlink(home_dir.join("Library/Keychains"), &keychains_link).is_ok());
        assert_symlink_protected(&guard, &keychains_link);
    }
}

/// 验证用户敏感凭据目录、顶层用户目录与仓库元数据目录均受保护。
#[test]
fn blocks_sensitive_user_directories_and_git_metadata() {
    let guard = MacOsSafetyGuard;

    let git_paths = [
        "/Users/example/project/.git",
        "/Users/example/project/.git/config",
        "/Users/example/project/.git/objects/pack",
        "/private/tmp/repo/.git/HEAD",
    ];
    for raw in git_paths {
        assert_protected(&guard, Path::new(raw));
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        let protected_relatives = [
            "",
            ".ssh",
            ".ssh/id_ed25519",
            ".SSH/config",
            ".gnupg",
            ".gnupg/pubring.kbx",
            ".gnupg/private-keys-v1.d/key.grip",
            ".aws",
            ".aws/credentials",
            ".kube",
            ".kube/config",
            "Documents",
            "Desktop",
            "Downloads",
            "Pictures",
            "Movies",
            "Music",
            "Public",
            "Applications",
            "Library",
            "Library/Keychains",
            "Library/Keychains/login.keychain-db",
            "Library/Application Support",
            "Library/Caches",
            "Library/Preferences",
            "Library/Containers",
            "Library/Group Containers",
            "Library/LaunchAgents",
        ];

        for rel in protected_relatives {
            let candidate = if rel.is_empty() {
                home_dir.clone()
            } else {
                home_dir.join(rel)
            };
            assert_protected(&guard, &candidate);
        }

        assert!(
            guard
                .validate_removable(&home_dir.join("Downloads/sample-installer.dmg"))
                .is_ok()
        );
        assert!(
            guard
                .validate_removable(&home_dir.join("Documents/draft-notes.txt"))
                .is_ok()
        );
    }
}

/// 验证空路径、相对路径、根目录与全部顶层系统关键目录会被拦截。
#[test]
fn blocks_empty_relative_root_and_top_level_system_directories() {
    let guard = MacOsSafetyGuard;

    for empty in ["", "   ", "\t\n"] {
        assert!(
            matches!(
                guard.validate_removable(Path::new(empty)),
                Err(DomainError::InvalidArgument(_))
            ),
            "expected InvalidArgument for blank path {empty:?}"
        );
    }

    for relative in [
        "relative/path",
        "./local",
        "../parent",
        "Applications/Demo.app",
    ] {
        assert_protected(&guard, Path::new(relative));
    }

    let critical_roots = [
        "/",
        "///",
        "/Applications",
        "/Applications/Utilities",
        "/Library",
        "/Library/Application Support",
        "/Library/Caches",
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/Library/Preferences",
        "/Library/PrivilegedHelperTools",
        "/System",
        "/System/Applications",
        "/System/Library",
        "/Users",
        "/Volumes",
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
        "/opt/homebrew/Cellar",
        "/opt/homebrew/Caskroom",
    ];

    for root in critical_roots {
        assert_protected(&guard, Path::new(root));
    }
}

/// 验证合法的用户级应用、缓存路径被放行且特权路径权限判定准确。
#[test]
fn allows_legitimate_user_paths_and_identifies_admin_paths() {
    let guard = MacOsSafetyGuard;

    let allowed_paths = [
        "/Applications/ExampleUtility.app",
        "/Users/example/Applications/LocalTool.app",
        "/Users/example/Library/Caches/com.example.utility",
        "/Users/example/Library/Application Support/com.example.utility",
        "/Users/example/Library/Preferences/com.example.utility.plist",
        "/private/tmp/ohmymac-safe-cleanup-item",
    ];

    for raw in allowed_paths {
        assert!(
            guard.validate_removable(Path::new(raw)).is_ok(),
            "expected path to be allowed: {raw}"
        );
    }

    assert!(MacOsSafetyGuard::requires_admin(Path::new(
        "/Library/PrivilegedHelperTools/com.example.helper"
    )));
    assert!(MacOsSafetyGuard::requires_admin(Path::new(
        "/Library/LaunchDaemons/com.example.daemon.plist"
    )));
    assert!(MacOsSafetyGuard::requires_admin(Path::new(
        "/Library/Extensions/Example.kext"
    )));
    assert!(!MacOsSafetyGuard::requires_admin(Path::new(
        "/Users/example/Library/Caches/com.example.app"
    )));
    assert!(!MacOsSafetyGuard::requires_admin(Path::new(
        "/Applications/ExampleUtility.app"
    )));
}
