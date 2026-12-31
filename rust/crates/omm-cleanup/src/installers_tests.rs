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

/// 验证文稿目录内带版本号压缩包不会被误判为旧安装包，下载目录压缩包绝不默认勾选为一键安全清理。
#[test]
fn documents_archives_ignored_and_downloads_archives_require_review() {
    let tmp = tempfile::tempdir().unwrap();
    let docs = tmp.path().join("Documents");
    let dl = tmp.path().join("Downloads");
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&dl).unwrap();

    fs::write(docs.join("finance-2024.01.zip"), vec![1u8; 4096]).unwrap();
    fs::write(docs.join("finance-2024.02.zip"), vec![2u8; 4096]).unwrap();
    fs::write(docs.join("dataset-v1.0.tar.gz"), vec![3u8; 4096]).unwrap();
    fs::write(docs.join("dataset-v2.0.tar.gz"), vec![4u8; 4096]).unwrap();

    fs::write(dl.join("tool-1.0.zip"), vec![5u8; 4096]).unwrap();
    fs::write(dl.join("tool-2.0.zip"), vec![6u8; 4096]).unwrap();

    let cfg = CleanupConfig::default_macos();
    let items = scan_old_installers(&[docs, dl], &cfg);

    assert!(
        !items
            .iter()
            .any(|i| i.title.starts_with("finance-") || i.title.starts_with("dataset-")),
        "Documents archives must never be classified as installers: {items:?}"
    );

    let tool_old = items
        .iter()
        .find(|i| i.title == "tool-1.0.zip")
        .expect("downloads archive candidate expected");
    assert_eq!(tool_old.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!tool_old.recommended_selected);
}

/// 验证文稿与下载目录存在同版本安装包时优先保留文稿副本，且文稿目录旧安装包需人工审阅。
#[test]
fn same_version_installer_prefers_documents_as_primary() {
    let tmp = tempfile::tempdir().unwrap();
    let docs = tmp.path().join("Documents");
    let dl = tmp.path().join("Downloads");
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&dl).unwrap();

    let doc_dmg = docs.join("Studio-1.0.0.dmg");
    let dl_dmg = dl.join("Studio-1.0.0.dmg");
    fs::write(&doc_dmg, vec![7u8; 4096]).unwrap();
    fs::write(&dl_dmg, vec![7u8; 4096]).unwrap();

    let older = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    fs::OpenOptions::new()
        .write(true)
        .open(&doc_dmg)
        .unwrap()
        .set_modified(older)
        .unwrap();

    let cfg = CleanupConfig::default_macos();
    let items = scan_old_installers(&[docs, dl], &cfg);
    assert_eq!(items.len(), 2);

    let primary = items.iter().find(|i| i.is_group_primary).unwrap();
    assert!(primary.target_path.contains("Documents"));
    let secondary = items.iter().find(|i| !i.is_group_primary).unwrap();
    assert!(secondary.target_path.contains("Downloads"));
    assert!(secondary.recommended_selected);
}
