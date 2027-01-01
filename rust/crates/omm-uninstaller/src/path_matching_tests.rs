//! 验证路径分类、通配符安全展开、通用词过滤与同源兄弟应用隔离规则的完整矩阵。

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use omm_domain::{
    ArtifactCategory, BinaryArchitecture, CodeSignStatus, ConfidenceLevel, InstallSource,
    NotarizationStatus, SoftwareItem,
};

use super::{
    AppMatchContext, CandidateSpec, build_heuristic_keys, category_sort_rank,
    classify_path_category, expand_safe_glob, expand_tilde, insert_candidate, is_generic_token,
    is_overly_broad_library_glob, match_directory_entry, normalize_name, scan_directory_for_app,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于路径匹配测试的最小软件模型。
fn sample_item(name: &str, install_path: &str, brew_token: Option<&str>) -> SoftwareItem {
    SoftwareItem {
        id: format!("app:{name}"),
        name: name.to_string(),
        bundle_id: Some("com.acme.suite".to_string()),
        version: None,
        bundle_version: None,
        source: InstallSource::AppBundle,
        install_path: install_path.to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: None,
        is_protected: false,
        brew_token: brew_token.map(ToOwned::to_owned),
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 验证所有资源库路径前缀与默认回退路径都能被准确映射至目标文件分类。
#[test]
fn classify_path_category_covers_every_library_location() {
    let home = Path::new("/Users/tester");
    let cases = [
        (
            "/Users/tester/Library/Caches/com.demo.app.ShipIt",
            ArtifactCategory::ShipItUpdater,
        ),
        (
            "/Users/tester/Library/Caches/com.demo.app-updater",
            ArtifactCategory::ShipItUpdater,
        ),
        (
            "/Users/tester/Library/Caches/com.demo.app",
            ArtifactCategory::Cache,
        ),
        (
            "/Users/tester/Library/HTTPStorages/com.demo.app",
            ArtifactCategory::UserData,
        ),
        (
            "/Users/tester/Library/WebKit/com.demo.app",
            ArtifactCategory::UserData,
        ),
        ("/Users/tester/Library/Logs/DemoApp", ArtifactCategory::Logs),
        (
            "/Users/tester/Library/Preferences/com.demo.app.plist",
            ArtifactCategory::Preferences,
        ),
        (
            "/Users/tester/Library/Group Containers/TEAM.group.demo",
            ArtifactCategory::GroupContainer,
        ),
        (
            "/Users/tester/Library/Containers/com.demo.app",
            ArtifactCategory::Container,
        ),
        (
            "/Library/LaunchDaemons/com.demo.daemon.plist",
            ArtifactCategory::PrivilegedHelper,
        ),
        (
            "/Library/PrivilegedHelperTools/com.demo.helper",
            ArtifactCategory::PrivilegedHelper,
        ),
        (
            "/Users/tester/Library/LaunchAgents/com.demo.agent.plist",
            ArtifactCategory::LaunchAgent,
        ),
        (
            "/Users/tester/Documents/DemoData",
            ArtifactCategory::UserData,
        ),
        ("/opt/custom/DemoData", ArtifactCategory::UserData),
    ];

    for (raw, expected) in cases {
        assert_eq!(
            classify_path_category(Path::new(raw), Some(home)),
            expected,
            "unexpected category for {raw}"
        );
    }
    assert_eq!(
        classify_path_category(Path::new("/var/tmp/demo"), None),
        ArtifactCategory::UserData
    );
}

/// 验证 11 种文件分类排序权重严格单调递增且覆盖全部枚举分支。
#[test]
fn category_sort_rank_orders_all_artifact_categories_monotonically() {
    let ordered = [
        ArtifactCategory::Cache,
        ArtifactCategory::ShipItUpdater,
        ArtifactCategory::Logs,
        ArtifactCategory::HomebrewCache,
        ArtifactCategory::UserData,
        ArtifactCategory::Container,
        ArtifactCategory::GroupContainer,
        ArtifactCategory::Preferences,
        ArtifactCategory::LaunchAgent,
        ArtifactCategory::PrivilegedHelper,
        ArtifactCategory::AppBinary,
    ];
    for (idx, cat) in ordered.iter().enumerate() {
        assert_eq!(category_sort_rank(*cat) as usize, idx);
    }
}

/// 验证宽泛通配符检测与安全展开拦截危险根目录、上级跳转并限制最大匹配条数。
#[test]
fn glob_validation_and_expansion_enforce_bounds_and_safety() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let caches = home.join("Library/Caches");
    fs::create_dir_all(&caches)?;

    for i in 0..70 {
        fs::write(caches.join(format!("com.demo.item-{i:02}")), b"x")?;
    }

    assert!(!is_overly_broad_library_glob(
        "/Users/demo/Library/Caches/com.foo",
        Some(&home)
    ));
    assert!(!is_overly_broad_library_glob(
        "/Users/demo/Library/Caches/*",
        None
    ));
    assert!(is_overly_broad_library_glob(
        &format!("{}/Library/Caches/*", home.display()),
        Some(&home)
    ));
    assert!(is_overly_broad_library_glob("/Applications/*", Some(&home)));
    assert!(!is_overly_broad_library_glob(
        &format!("{}/Library/Caches/com.demo.*", home.display()),
        Some(&home)
    ));

    assert!(expand_safe_glob("/tmp/../etc/*").is_empty());
    assert!(expand_safe_glob("[unclosed-pattern").is_empty());
    assert_eq!(
        expand_safe_glob("/tmp/exact-file"),
        vec![PathBuf::from("/tmp/exact-file")]
    );
    let expanded = expand_safe_glob(&format!("{}/com.demo.item-*", caches.display()));
    assert_eq!(expanded.len(), 64);

    assert_eq!(
        expand_tilde("~/Library/Caches", Some(&home)),
        home.join("Library/Caches").to_string_lossy()
    );
    assert_eq!(expand_tilde("/abs/path", Some(&home)), "/abs/path");
    assert_eq!(expand_tilde("~/Library/Caches", None), "~/Library/Caches");
    Ok(())
}

/// 验证同源兄弟应用隔离与共享容器归属准确识别独占与共享容器。
#[test]
fn peer_isolation_and_group_containers_behave_accurately() -> TestResult {
    let mut peer_bundles = HashSet::new();
    peer_bundles.insert("com.acme".to_string());
    peer_bundles.insert("com.acme.suite.pro".to_string());
    let mut peer_groups = HashSet::new();
    peer_groups.insert("group.com.acme.shared".to_string());

    let group_lowers = vec![
        "group.com.acme.shared".to_string(),
        "group.com.acme.solo".to_string(),
    ];
    let heuristic_keys = vec!["acmesuite".to_string()];
    let ctx = AppMatchContext {
        bundle_lower: Some("com.acme.suite"),
        group_lowers: &group_lowers,
        heuristic_keys: &heuristic_keys,
        peer_bundles: &peer_bundles,
        peer_group_ids: &peer_groups,
    };

    assert!(
        match_directory_entry(
            "TEAM1.com.acme.suite.pro.data",
            ArtifactCategory::GroupContainer,
            &ctx
        )
        .is_none()
    );
    let own_group_by_bid = match_directory_entry(
        "TEAM1.com.acme.suite.extra",
        ArtifactCategory::GroupContainer,
        &ctx,
    )
    .ok_or("expected own group container match by bundle id")?;
    assert_eq!(own_group_by_bid.confidence, ConfidenceLevel::Exact);
    assert!(!own_group_by_bid.shared_with_peer);
    assert!(
        match_directory_entry("com.acme.suite.pro.sub", ArtifactCategory::Cache, &ctx).is_none()
    );

    let solo_group = match_directory_entry(
        "TEAM2.group.com.acme.solo",
        ArtifactCategory::GroupContainer,
        &ctx,
    )
    .ok_or("expected unshared group container match")?;
    assert!(!solo_group.shared_with_peer);

    let shared_group = match_directory_entry(
        "TEAM2.group.com.acme.shared",
        ArtifactCategory::GroupContainer,
        &ctx,
    )
    .ok_or("expected shared group container match")?;
    assert!(shared_group.shared_with_peer);
    assert!(match_directory_entry("AcmeSuite", ArtifactCategory::Container, &ctx).is_none());
    Ok(())
}

/// 验证精确候选不被启发式覆盖、启发式键过滤通用词及目录扫描权限受限边界。
#[test]
fn candidate_precedence_heuristic_keys_and_scan_permissions_behave_accurately() -> TestResult {
    let mut map = HashMap::new();
    let p = PathBuf::from("/tmp/cache-entry");
    insert_candidate(
        &mut map,
        p.clone(),
        CandidateSpec {
            category: ArtifactCategory::Cache,
            confidence: ConfidenceLevel::Exact,
            reason: "exact".to_string(),
            known_size: None,
            shared_with_peer: false,
        },
    );
    insert_candidate(
        &mut map,
        p.clone(),
        CandidateSpec {
            category: ArtifactCategory::Cache,
            confidence: ConfidenceLevel::Heuristic,
            reason: "heuristic".to_string(),
            known_size: None,
            shared_with_peer: false,
        },
    );
    assert_eq!(
        map.get(&p).map(|s| s.confidence),
        Some(ConfidenceLevel::Exact)
    );

    let item = sample_item("Helper", "/Applications/WarpDrive.app", Some("warp-cli"));
    let keys = build_heuristic_keys(&item);
    assert!(keys.contains(&"warpdrive".to_string()));
    assert!(keys.contains(&"warpcli".to_string()));
    assert!(!keys.contains(&"helper".to_string()));
    assert!(is_generic_token("helper"));
    assert_eq!(normalize_name("Warp-Drive 2.0"), "warpdrive20");

    let empty_bundles = HashSet::new();
    let empty_groups = HashSet::new();
    let ctx = AppMatchContext {
        bundle_lower: Some("com.acme.suite"),
        group_lowers: &[],
        heuristic_keys: &keys,
        peer_bundles: &empty_bundles,
        peer_group_ids: &empty_groups,
    };

    let tmp = tempfile::tempdir()?;
    let hidden_dir = tmp.path().join("scan_root");
    fs::create_dir_all(&hidden_dir)?;
    fs::write(hidden_dir.join(".hidden"), b"skip")?;
    fs::set_permissions(&hidden_dir, fs::Permissions::from_mode(0o000))?;
    let mut out = HashMap::new();
    let restricted = scan_directory_for_app(&hidden_dir, ArtifactCategory::Cache, &ctx, &mut out);
    fs::set_permissions(&hidden_dir, fs::Permissions::from_mode(0o755))?;
    assert_eq!(restricted, 1);

    let restricted_ok =
        scan_directory_for_app(&hidden_dir, ArtifactCategory::Cache, &ctx, &mut out);
    assert_eq!(restricted_ok, 0);
    assert!(out.is_empty());
    Ok(())
}
