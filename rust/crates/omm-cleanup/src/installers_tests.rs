//! 旧安装包多版本归组与筛选逻辑的单元测试。

use super::*;

/// 验证多版本安装包能够正确归组并保留最新版本文件。
#[test]
fn groups_multi_version_installers_and_keeps_latest() {
    let tmp = tempfile::tempdir().unwrap();
    let dl = tmp.path().join("Downloads");
    fs::create_dir_all(&dl).unwrap();

    fs::write(dl.join("Docker-4.35.0-arm64.dmg"), vec![1u8; 4096]).unwrap();
    fs::write(dl.join("Docker-4.38.1-arm64.dmg"), vec![2u8; 4096]).unwrap();
    fs::write(dl.join("Docker-4.38.1-arm64 (1).dmg"), vec![2u8; 4096]).unwrap();
    fs::write(dl.join("Surge-5.10.0.dmg"), vec![3u8; 4096]).unwrap();
    fs::write(dl.join("Surge-5.11.2.dmg"), vec![4u8; 4096]).unwrap();

    let cfg = CleanupConfig::default_macos();
    let items = scan_old_installers(&[dl], &cfg);

    let docker_items: Vec<_> = items
        .iter()
        .filter(|i| i.title.starts_with("Docker"))
        .collect();
    assert_eq!(docker_items.len(), 3);
    let kept_docker = docker_items.iter().find(|i| i.is_group_primary).unwrap();
    assert_eq!(kept_docker.title, "Docker-4.38.1-arm64.dmg");
    assert!(!kept_docker.recommended_selected);
    assert_eq!(
        docker_items
            .iter()
            .filter(|i| i.recommended_selected)
            .count(),
        2
    );

    let surge_items: Vec<_> = items
        .iter()
        .filter(|i| i.title.starts_with("Surge"))
        .collect();
    assert_eq!(surge_items.len(), 2);
    let kept_surge = surge_items.iter().find(|i| i.is_group_primary).unwrap();
    assert_eq!(kept_surge.title, "Surge-5.11.2.dmg");
}
