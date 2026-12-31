//! Docker 闲置镜像、孤立数据卷、停止容器与构建缓存清理项构造。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::days_since;

use super::cli::{DockerImageRow, DockerPsRow, DockerVolumeRow};
use super::parser::{parse_container_writable_size, parse_docker_timestamp, parse_human_size};

const MIN_BUILD_CACHE_BYTES: u64 = 10 * 1_048_576; // 构建缓存纳入清理建议的最小体积阈值

/// 保存容器当前正在引用的镜像、数据卷与宿主机挂载路径集合。
pub(super) struct DockerUsageRefs {
    pub(super) used_image_ids: HashSet<String>,
    pub(super) used_image_refs: HashSet<String>,
    pub(super) used_volumes: HashSet<String>,
    pub(super) bind_mounts: Vec<(String, PathBuf)>,
}

/// 封装构造 Docker 清理项所需的运行时名称、配置与基准时间。
pub(super) struct DockerItemContext<'a> {
    pub(super) runtime_name: &'a str,
    pub(super) config: &'a CleanupConfig,
    pub(super) now: i64,
}

/// 筛选不被任何容器引用的悬空或超期未用镜像并构造清理项。
pub(super) fn collect_unused_image_items(
    images: Vec<DockerImageRow>,
    usage: &DockerUsageRefs,
    ctx: &DockerItemContext<'_>,
) -> Vec<CleanupItem> {
    let mut seen_image_ids = HashSet::new();
    let mut items = Vec::new();

    for img in images {
        if !seen_image_ids.insert(img.id.clone()) {
            continue;
        }
        if let Some(item) = build_unused_image_item(img, usage, ctx) {
            items.push(item);
        }
    }
    items
}

/// 评估单条镜像记录是否属于可回收闲置镜像并构造清理项。
fn build_unused_image_item(
    img: DockerImageRow,
    usage: &DockerUsageRefs,
    ctx: &DockerItemContext<'_>,
) -> Option<CleanupItem> {
    let short_id = img
        .id
        .strip_prefix("sha256:")
        .unwrap_or(&img.id)
        .chars()
        .take(12)
        .collect::<String>();
    let resource_id = img.id.clone();
    let item_id = format!("docker:image:{short_id}");
    if ctx.config.is_ignored(&resource_id)
        || ctx.config.is_ignored(&short_id)
        || ctx.config.is_ignored(&item_id)
    {
        return None;
    }

    let repo_tag = format!("{}:{}", img.repository, img.tag);
    let is_referenced = usage.used_image_ids.contains(&img.id)
        || usage.used_image_ids.contains(&short_id)
        || usage.used_image_refs.contains(&repo_tag)
        || usage.used_image_refs.contains(&img.repository)
        || usage.used_image_refs.contains(&short_id);
    if is_referenced {
        return None;
    }

    let is_dangling = img.repository == "<none>" && img.tag == "<none>";
    let created_epoch = parse_docker_timestamp(&img.created_at);
    let inactive = created_epoch.map(|ts| days_since(ts, ctx.now));
    if !is_dangling && inactive.unwrap_or(0) < ctx.config.docker_unused_days {
        return None;
    }

    let size_bytes = parse_human_size(&img.size);
    let title = if is_dangling {
        format!("悬空镜像 <none> ({short_id})")
    } else {
        repo_tag
    };
    let reason = if is_dangling {
        "无标签且不被任何容器依赖的悬空镜像层（Dangling Image），可安全移除".to_string()
    } else {
        format!(
            "不被任何容器（含已停止容器）依赖，且已创建 {} 天未更新（阈值 {} 天）",
            inactive.unwrap_or(0),
            ctx.config.docker_unused_days
        )
    };

    Some(CleanupItem {
        id: item_id,
        category: CleanupCategory::DockerSlimming,
        subcategory: if is_dangling {
            "悬空镜像 (Dangling)".to_string()
        } else {
            "超期未用镜像".to_string()
        },
        title,
        target_path: format!("docker://image/{short_id}"),
        resource_id,
        size_bytes,
        last_modified_epoch_secs: created_epoch,
        inactive_days: inactive,
        risk: if is_dangling {
            CleanupRiskLevel::Safe
        } else {
            CleanupRiskLevel::ReviewRequired
        },
        action: CleanupActionKind::DockerImageRemove,
        recommended_selected: is_dangling,
        reason,
        rebuild_hint: Some(
            "若后续需要，可通过 `docker pull` 或重新 `docker build` 恢复（清理不可移入废纸篓）"
                .to_string(),
        ),
        group_id: Some("docker:images".to_string()),
        group_title: Some(format!("Docker 闲置镜像（{}）", ctx.runtime_name)),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("运行时：{}", ctx.runtime_name),
            format!("Image ID：{short_id}"),
            format!("创建时间：{}", img.created_at),
            "容器依赖数：0".to_string(),
        ],
    })
}

/// 筛选未被任何容器挂载的孤立数据卷并构造需人工复核的清理项。
pub(super) fn collect_unused_volume_items(
    volumes: Vec<DockerVolumeRow>,
    volume_sizes: &HashMap<String, u64>,
    usage: &DockerUsageRefs,
    ctx: &DockerItemContext<'_>,
) -> Vec<CleanupItem> {
    let mut items = Vec::new();
    for vol in volumes {
        let item_id = format!("docker:volume:{}", vol.name);
        if usage.used_volumes.contains(&vol.name)
            || ctx.config.is_ignored(&vol.name)
            || ctx.config.is_ignored(&item_id)
        {
            continue;
        }
        let size_bytes = volume_sizes.get(&vol.name).copied().unwrap_or(0);
        let short_name = if vol.name.len() > 24 && vol.name.chars().all(|c| c.is_ascii_hexdigit()) {
            format!("匿名卷 {}…", &vol.name[..12])
        } else {
            vol.name.clone()
        };

        items.push(CleanupItem {
            id: item_id,
            category: CleanupCategory::DockerSlimming,
            subcategory: "孤立数据卷 (Volume)".to_string(),
            title: short_name,
            target_path: format!("docker://volume/{}", vol.name),
            resource_id: vol.name.clone(),
            size_bytes,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::ReviewRequired,
            action: CleanupActionKind::DockerVolumeRemove,
            recommended_selected: false,
            reason: "未被任何容器挂载的孤立数据卷；可能包含历史数据库或持久化数据，请确认不再需要后再清理".to_string(),
            rebuild_hint: Some(
                "警告：Docker 数据卷删除不可撤销，无法从废纸篓找回，请确认已备份关键数据"
                    .to_string(),
            ),
            group_id: Some("docker:volumes".to_string()),
            group_title: Some(format!("Docker 孤立数据卷（{}）", ctx.runtime_name)),
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![
                format!("运行时：{}", ctx.runtime_name),
                format!("Volume 名称：{}", vol.name),
                format!("驱动：{}", vol.driver),
                "容器挂载数：0".to_string(),
            ],
        });
    }
    items
}

/// 筛选长期处于停止状态的容器并构造需人工复核的清理项。
pub(super) fn collect_stopped_container_items(
    containers: &[DockerPsRow],
    ctx: &DockerItemContext<'_>,
) -> Vec<CleanupItem> {
    let mut items = Vec::new();
    for c in containers {
        let state = c.state.to_lowercase();
        if state != "exited" && state != "created" {
            continue;
        }
        let short_id: String = c.id.chars().take(12).collect();
        let item_id = format!("docker:container:{short_id}");
        if ctx.config.is_ignored(&c.id)
            || ctx.config.is_ignored(&c.names)
            || ctx.config.is_ignored(&short_id)
            || ctx.config.is_ignored(&item_id)
        {
            continue;
        }
        let created_epoch = parse_docker_timestamp(&c.created_at);
        let inactive = created_epoch.map(|ts| days_since(ts, ctx.now));
        if inactive.unwrap_or(0) < ctx.config.docker_unused_days {
            continue;
        }
        let writable_size = parse_container_writable_size(&c.size);

        items.push(CleanupItem {
            id: item_id,
            category: CleanupCategory::DockerSlimming,
            subcategory: "长期停止容器".to_string(),
            title: format!("{} ({short_id})", c.names),
            target_path: format!("docker://container/{}", c.names),
            resource_id: c.id.clone(),
            size_bytes: writable_size,
            last_modified_epoch_secs: created_epoch,
            inactive_days: inactive,
            risk: CleanupRiskLevel::ReviewRequired,
            action: CleanupActionKind::DockerContainerRemove,
            recommended_selected: false,
            reason: format!(
                "容器已停止（{}），创建已 {} 天；移除后还可释放其对底层镜像/数据卷的依赖占用",
                c.status,
                inactive.unwrap_or(0)
            ),
            rebuild_hint: Some(
                "清理仅移除容器实例，不会自动删除关联命名数据卷；如需恢复可重新运行镜像"
                    .to_string(),
            ),
            group_id: Some("docker:containers".to_string()),
            group_title: Some(format!("Docker 长期停止容器（{}）", ctx.runtime_name)),
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![
                format!("镜像：{}", c.image),
                format!("状态：{}", c.status),
                format!("容器 ID：{short_id}"),
            ],
        });
    }
    items
}

/// 当可回收构建缓存超出体积阈值时构造构建缓存清理项。
pub(super) fn build_build_cache_item(
    reclaimable_bytes: u64,
    ctx: &DockerItemContext<'_>,
) -> Option<CleanupItem> {
    if reclaimable_bytes < MIN_BUILD_CACHE_BYTES || ctx.config.is_ignored("docker:build_cache") {
        return None;
    }

    Some(CleanupItem {
        id: "docker:build_cache".to_string(),
        category: CleanupCategory::DockerSlimming,
        subcategory: "BuildKit 构建缓存".to_string(),
        title: "Docker Buildx / BuildKit 构建缓存".to_string(),
        target_path: "docker://build-cache".to_string(),
        resource_id: "docker:build_cache".to_string(),
        size_bytes: reclaimable_bytes,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::DockerBuildCachePrune,
        recommended_selected: true,
        reason: "镜像构建阶段产生的可回收缓存层，清理不影响任何已构建镜像和运行容器".to_string(),
        rebuild_hint: Some("下次执行 `docker build` 时会自动按需重新缓存层".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("运行时：{}", ctx.runtime_name),
            "执行命令：docker builder prune --force".to_string(),
        ],
    })
}
