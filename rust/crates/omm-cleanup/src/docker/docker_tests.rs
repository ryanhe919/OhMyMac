//! 验证 Docker 解析器、运行时识别、资源过滤、安全校验与命令超时处理的正负例与边界。

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::{CleanupActionKind, CleanupConfig, CleanupRiskLevel};

use super::cli::{
    DockerImageRow, DockerInspectContainer, DockerInspectMount, DockerPsRow, DockerVolumeRow,
    detect_runtime_name, inspect_containers, list_containers, list_images, list_volumes,
    query_system_df, run_docker,
};
use super::items::{
    DockerItemContext, build_build_cache_item, collect_stopped_container_items,
    collect_unused_image_items, collect_unused_volume_items,
};
use super::parser::{parse_container_writable_size, parse_docker_timestamp, parse_human_size};
use super::{
    collect_usage_refs, is_docker_already_gone_error, is_valid_docker_resource_id,
    resolve_docker_action_args, scan_docker_cleanup_items,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 在临时目录写入具备可执行权限的模拟 Docker 脚本文件。
fn write_executable_stub(dir: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证容量与时间戳解析器覆盖全部单位、时区偏移与非法输入边界。
#[test]
fn docker_parser_covers_all_units_timezones_and_invalid_inputs() {
    assert_eq!(parse_human_size(""), 0);
    assert_eq!(parse_human_size("   "), 0);
    assert_eq!(parse_human_size("abc"), 0);
    assert_eq!(parse_human_size("10"), 10);
    assert_eq!(parse_human_size("1,000B"), 1_000);
    assert_eq!(parse_human_size("2k"), 2_000);
    assert_eq!(parse_human_size("2KiB"), 2_048);
    assert_eq!(parse_human_size("3M"), 3_000_000);
    assert_eq!(parse_human_size("2MiB"), 2_097_152);
    assert_eq!(parse_human_size("4G"), 4_000_000_000);
    assert_eq!(parse_human_size("1TB"), 1_000_000_000_000);
    assert_eq!(parse_human_size("1TiB"), 1_099_511_627_776);
    assert_eq!(parse_human_size("99UNKNOWN"), 99);

    assert_eq!(
        parse_container_writable_size("12.5MB (virtual 400MB)"),
        12_500_000
    );
    assert_eq!(parse_container_writable_size(""), 0);

    assert!(parse_docker_timestamp("2025-01").is_none());
    assert!(parse_docker_timestamp("2025-13-01 00:00:00 +0000").is_none());
    assert!(parse_docker_timestamp("2025-01-32 00:00:00 +0000").is_none());
    assert!(parse_docker_timestamp("bad-date-xx 00:00:00 +0000").is_none());

    let utc = parse_docker_timestamp("2024-02-29 12:00:00 +0000 UTC");
    let minus_five = parse_docker_timestamp("2024-02-29 07:00:00 -0500 EST");
    let colon_tz = parse_docker_timestamp("2024-02-29T17:30:00+05:30");
    assert_eq!(utc, minus_five);
    assert_eq!(utc, colon_tz);
    assert_eq!(parse_docker_timestamp("2024-02-29 12:00:00 +08"), utc);
    assert_eq!(parse_docker_timestamp("2024-02-29 12:00:00 +abcd"), utc);
}

/// 验证 Docker 运行时名称识别、资源标识安全校验、已移除判定与动作参数映射。
#[test]
fn docker_runtime_detection_validation_and_action_mapping_work() {
    assert_eq!(detect_runtime_name("OrbStack|orb"), "OrbStack");
    assert_eq!(
        detect_runtime_name("Docker Desktop|desktop"),
        "Docker Desktop"
    );
    assert_eq!(detect_runtime_name("Ubuntu|colima"), "Colima");
    assert_eq!(detect_runtime_name("Rancher Desktop|rd"), "Rancher Desktop");
    assert_eq!(detect_runtime_name("Alpine|lima-default"), "Lima");
    assert_eq!(detect_runtime_name("Debian|custom"), "Docker");

    assert!(is_valid_docker_resource_id("sha256:abcdef123456"));
    assert!(is_valid_docker_resource_id(
        "ghcr.io/org/app:v1.2_3@sha256:ab"
    ));
    assert!(!is_valid_docker_resource_id(""));
    assert!(!is_valid_docker_resource_id("-rf"));
    assert!(!is_valid_docker_resource_id(".hidden"));
    assert!(!is_valid_docker_resource_id("a..b"));
    assert!(!is_valid_docker_resource_id("bad id;rm"));
    assert!(!is_valid_docker_resource_id(&"a".repeat(257)));

    assert!(is_docker_already_gone_error("Error: No such image: foo"));
    assert!(is_docker_already_gone_error(
        "Error: No such container: bar"
    ));
    assert!(is_docker_already_gone_error("Error: no such volume: baz"));
    assert!(is_docker_already_gone_error("resource not found"));
    assert!(!is_docker_already_gone_error("daemon permission denied"));

    assert_eq!(
        resolve_docker_action_args(CleanupActionKind::DockerImageRemove, "img1"),
        Some(vec!["image", "rm", "img1"])
    );
    assert_eq!(
        resolve_docker_action_args(CleanupActionKind::DockerVolumeRemove, "vol1"),
        Some(vec!["volume", "rm", "vol1"])
    );
    assert_eq!(
        resolve_docker_action_args(CleanupActionKind::DockerContainerRemove, "ctr1"),
        Some(vec!["rm", "ctr1"])
    );
    assert_eq!(
        resolve_docker_action_args(CleanupActionKind::DockerBuildCachePrune, ""),
        Some(vec!["builder", "prune", "--force"])
    );
    assert!(resolve_docker_action_args(CleanupActionKind::MoveToTrash, "x").is_none());
}

/// 构造用于测试 Docker 引用采集与资源过滤的容器和详情夹具。
fn sample_containers_and_inspects() -> (Vec<DockerPsRow>, Vec<DockerInspectContainer>) {
    let containers = vec![
        DockerPsRow {
            id: "111111111111aaaa".to_string(),
            image: "postgres:16".to_string(),
            names: "pg-live".to_string(),
            state: "running".to_string(),
            status: "Up 10 days".to_string(),
            created_at: "2024-01-01 00:00:00 +0000".to_string(),
            size: "5MB (virtual 200MB)".to_string(),
        },
        DockerPsRow {
            id: "222222222222bbbb".to_string(),
            image: "alpine:3.18".to_string(),
            names: "old-job".to_string(),
            state: "exited".to_string(),
            status: "Exited (0) 60 days ago".to_string(),
            created_at: "2025-01-01 00:00:00 +0000".to_string(),
            size: "12MB (virtual 30MB)".to_string(),
        },
        DockerPsRow {
            id: "333333333333cccc".to_string(),
            image: "alpine:3.19".to_string(),
            names: "recent-job".to_string(),
            state: "created".to_string(),
            status: "Created".to_string(),
            created_at: "2025-05-25 00:00:00 +0000".to_string(),
            size: "1MB (virtual 10MB)".to_string(),
        },
        DockerPsRow {
            id: "444444444444dddd".to_string(),
            image: "alpine:3.17".to_string(),
            names: "ignored-job".to_string(),
            state: "exited".to_string(),
            status: "Exited".to_string(),
            created_at: "2024-01-01 00:00:00 +0000".to_string(),
            size: "2MB".to_string(),
        },
    ];
    let inspected = vec![
        DockerInspectContainer {
            name: "/pg-live".to_string(),
            image: "sha256:aaaa1111bbbb2222cccc3333dddd4444".to_string(),
            mounts: vec![
                DockerInspectMount {
                    mount_type: "volume".to_string(),
                    name: "pg_active_vol".to_string(),
                    source: "/var/lib/docker/volumes/pg_active_vol".to_string(),
                },
                DockerInspectMount {
                    mount_type: "bind".to_string(),
                    name: String::new(),
                    source: "/Users/dev/project".to_string(),
                },
                DockerInspectMount {
                    mount_type: "tmpfs".to_string(),
                    name: String::new(),
                    source: String::new(),
                },
            ],
        },
        DockerInspectContainer {
            name: "/empty-img".to_string(),
            image: String::new(),
            mounts: Vec::new(),
        },
    ];
    (containers, inspected)
}

/// 验证 Docker 镜像构造器精准区分引用镜像、悬空镜像、超期镜像、近期镜像与忽略镜像。
#[test]
fn docker_unused_image_builder_filters_referenced_recent_duplicate_and_ignored() {
    let now = parse_docker_timestamp("2025-06-01 00:00:00 +0000").unwrap_or(0);
    let (containers, inspected) = sample_containers_and_inspects();
    let usage = collect_usage_refs(&containers, &inspected);
    assert!(usage.used_image_ids.contains("aaaa1111bbbb"));
    assert!(usage.used_volumes.contains("pg_active_vol"));
    assert_eq!(
        usage.bind_mounts,
        vec![("pg-live".to_string(), PathBuf::from("/Users/dev/project"))]
    );

    let mut cfg = CleanupConfig::default_macos();
    cfg.docker_unused_days = 30;
    cfg.ignored_paths
        .push("docker:image:999999999999".to_string());
    let ctx = DockerItemContext {
        runtime_name: "OrbStack",
        config: &cfg,
        now,
    };

    let images = vec![
        DockerImageRow {
            id: "sha256:aaaa1111bbbb2222cccc3333dddd4444".to_string(),
            repository: "postgres".to_string(),
            tag: "16".to_string(),
            size: "400MB".to_string(),
            created_at: "2024-01-01 00:00:00 +0000".to_string(),
        },
        DockerImageRow {
            id: "sha256:deadbeef000011112222333344445555".to_string(),
            repository: "<none>".to_string(),
            tag: "<none>".to_string(),
            size: "120MB".to_string(),
            created_at: "2025-05-30 00:00:00 +0000".to_string(),
        },
        DockerImageRow {
            id: "sha256:deadbeef000011112222333344445555".to_string(),
            repository: "<none>".to_string(),
            tag: "<none>".to_string(),
            size: "120MB".to_string(),
            created_at: "2025-05-30 00:00:00 +0000".to_string(),
        },
        DockerImageRow {
            id: "sha256:555566667777888899990000aaaabbbb".to_string(),
            repository: "node".to_string(),
            tag: "18".to_string(),
            size: "900MB".to_string(),
            created_at: "2025-01-01 00:00:00 +0000".to_string(),
        },
        DockerImageRow {
            id: "sha256:1234567890abcdef1234567890abcdef".to_string(),
            repository: "node".to_string(),
            tag: "22".to_string(),
            size: "900MB".to_string(),
            created_at: "2025-05-29 00:00:00 +0000".to_string(),
        },
        DockerImageRow {
            id: "sha256:99999999999900001111222233334444".to_string(),
            repository: "ignored".to_string(),
            tag: "1".to_string(),
            size: "100MB".to_string(),
            created_at: "2024-01-01 00:00:00 +0000".to_string(),
        },
    ];
    let img_items = collect_unused_image_items(images, &usage, &ctx);
    assert_eq!(img_items.len(), 2);
    assert!(
        img_items
            .iter()
            .any(|i| i.risk == CleanupRiskLevel::Safe && i.recommended_selected)
    );
    assert!(
        img_items
            .iter()
            .any(|i| i.title == "node:18" && i.risk == CleanupRiskLevel::ReviewRequired)
    );
}

/// 验证孤立数据卷、长期停止容器与构建缓存构造器正确处理匿名卷、忽略列表与体积阈值。
#[test]
fn docker_volume_container_and_build_cache_builders_apply_thresholds_and_ignores() {
    let now = parse_docker_timestamp("2025-06-01 00:00:00 +0000").unwrap_or(0);
    let (containers, inspected) = sample_containers_and_inspects();
    let usage = collect_usage_refs(&containers, &inspected);

    let mut cfg = CleanupConfig::default_macos();
    cfg.docker_unused_days = 30;
    cfg.ignored_paths.push("ignored-job".to_string());
    cfg.ignored_paths.push("ignored_vol".to_string());
    let ctx = DockerItemContext {
        runtime_name: "OrbStack",
        config: &cfg,
        now,
    };

    let anon_hex = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    let volumes = vec![
        DockerVolumeRow {
            name: "pg_active_vol".to_string(),
            driver: "local".to_string(),
        },
        DockerVolumeRow {
            name: "ignored_vol".to_string(),
            driver: "local".to_string(),
        },
        DockerVolumeRow {
            name: anon_hex.to_string(),
            driver: "local".to_string(),
        },
        DockerVolumeRow {
            name: "orphan_named_vol".to_string(),
            driver: "local".to_string(),
        },
    ];
    let mut vol_sizes = HashMap::new();
    vol_sizes.insert("orphan_named_vol".to_string(), 50_000_000);
    let vol_items = collect_unused_volume_items(volumes, &vol_sizes, &usage, &ctx);
    assert_eq!(vol_items.len(), 2);
    assert!(vol_items.iter().any(|v| v.title.starts_with("匿名卷 ")));
    assert!(
        vol_items
            .iter()
            .any(|v| v.title == "orphan_named_vol" && v.size_bytes == 50_000_000)
    );

    let ctr_items = collect_stopped_container_items(&containers, &ctx);
    assert_eq!(ctr_items.len(), 1);
    assert!(ctr_items[0].title.starts_with("old-job"));
    assert_eq!(ctr_items[0].size_bytes, 12_000_000);

    assert!(build_build_cache_item(5_000_000, &ctx).is_none());
    assert!(build_build_cache_item(64_000_000, &ctx).is_some());

    cfg.ignored_paths.push("docker:build_cache".to_string());
    let ignored_ctx = DockerItemContext {
        runtime_name: "OrbStack",
        config: &cfg,
        now,
    };
    assert!(build_build_cache_item(64_000_000, &ignored_ctx).is_none());
}

/// 验证 Docker CLI 查询函数在模拟脚本、异常退出与超时场景下的端到端解析与容错能力。
#[tokio::test]
async fn docker_cli_queries_and_timeouts_work_with_stub_binary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let script = r#"#!/bin/sh
case "$1" in
  ps)
    printf '{"ID":"111111111111aaaa","Image":"redis:7","Names":"old-cache","State":"exited","Status":"Exited 45 days ago","CreatedAt":"2020-01-01 00:00:00 +0000","Size":"15MB (virtual 80MB)"}\n'
    ;;
  inspect)
    printf '[{"Name":"/old-cache","Image":"sha256:bbbb2222cccc3333dddd4444eeee5555","Mounts":[{"Type":"volume","Name":"used_vol","Source":"/data"},{"Type":"bind","Name":"","Source":"/tmp/bindsrc"}]}]\n'
    ;;
  images)
    printf '{"ID":"sha256:deadbeef000011112222333344445555","Repository":"<none>","Tag":"<none>","Size":"250MB","CreatedAt":"2020-01-01 00:00:00 +0000"}\n'
    ;;
  volume)
    printf '{"Name":"used_vol","Driver":"local"}\n{"Name":"stale_vol","Driver":"local"}\n'
    ;;
  system)
    if [ "$3" = "-v" ]; then
      printf 'Images space usage:\n\nLocal Volumes space usage:\n\nVOLUME NAME LINKS SIZE\nstale_vol 0 42MB\nused_vol 1 10MB\n\nBuild cache usage:\n'
    else
      printf '{"Type":"Images","Size":"1GB","Reclaimable":"250MB"}\n{"Type":"Build Cache","Size":"500MB","Reclaimable":"120MB (24%%)"}\n'
    fi
    ;;
  fail_stderr)
    echo "custom error detail" >&2
    exit 1
    ;;
  fail_silent)
    exit 2
    ;;
  sleep_forever)
    sleep 5
    ;;
esac
"#;
    let stub = write_executable_stub(tmp.path(), "docker", script)?;

    let containers = list_containers(&stub).await;
    assert_eq!(containers.len(), 1);
    assert!(inspect_containers(&stub, &[]).await.is_empty());
    let inspected = inspect_containers(&stub, &["111111111111aaaa".to_string()]).await;
    assert_eq!(inspected.len(), 1);
    let images = list_images(&stub).await;
    assert_eq!(images.len(), 1);
    let volumes = list_volumes(&stub).await;
    assert_eq!(volumes.len(), 2);
    let (vol_sizes, build_cache) = query_system_df(&stub).await;
    assert_eq!(vol_sizes.get("stale_vol"), Some(&42_000_000));
    assert_eq!(build_cache, 120_000_000);

    let usage = collect_usage_refs(&containers, &inspected);
    let cfg = CleanupConfig::default_macos();
    let items = scan_docker_cleanup_items(&stub, "OrbStack", &cfg, &containers, &usage).await;
    assert_eq!(items.len(), 4);
    assert!(items[0].size_bytes >= items[1].size_bytes);

    let err_stderr = run_docker(&stub, &["fail_stderr"], Duration::from_secs(2)).await;
    assert!(err_stderr.is_err_and(|m| m.contains("custom error detail")));
    let err_silent = run_docker(&stub, &["fail_silent"], Duration::from_secs(2)).await;
    assert!(err_silent.is_err_and(|m| m.contains("返回非零状态")));
    let err_timeout = run_docker(&stub, &["sleep_forever"], Duration::from_millis(80)).await;
    assert!(err_timeout.is_err_and(|m| m.contains("超时")));

    let missing = tmp.path().join("no-such-docker");
    assert!(list_containers(&missing).await.is_empty());
    assert!(
        inspect_containers(&missing, &["id1".to_string()])
            .await
            .is_empty()
    );
    assert!(list_images(&missing).await.is_empty());
    assert!(list_volumes(&missing).await.is_empty());
    assert_eq!(query_system_df(&missing).await, (HashMap::new(), 0));
    Ok(())
}
