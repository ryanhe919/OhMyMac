//! Docker 运行时探测、容器资源扫描与清理命令执行入口。

mod cli;
mod items;
mod parser;

use std::collections::HashSet;
use std::path::PathBuf;

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupConfig, CleanupItem,
};
use omm_scanner::now_epoch_secs;

pub use cli::find_docker_binary;
pub use parser::{parse_docker_timestamp, parse_human_size};

use cli::{
    DOCKER_ACTION_TIMEOUT, DOCKER_PROBE_TIMEOUT, DockerInspectContainer, DockerPsRow,
    detect_runtime_name, inspect_containers, list_containers, list_images, list_volumes,
    query_system_df, run_docker,
};
use items::{
    DockerItemContext, DockerUsageRefs, build_build_cache_item, collect_stopped_container_items,
    collect_unused_image_items, collect_unused_volume_items,
};

/// 描述 Docker 运行时探测结果、活跃挂载路径及可清理资源集合。
#[derive(Debug, Clone)]
pub struct DockerDiscovery {
    pub binary: Option<PathBuf>,
    pub available: bool,
    pub runtime_name: Option<String>,
    pub status_note: Option<String>,
    pub bind_mounts: Vec<(String, PathBuf)>,
    pub items: Vec<CleanupItem>,
}

/// 探测本机 Docker 运行时、采集容器挂载目录并按需扫描可瘦身资源。
pub async fn scan_docker(config: &CleanupConfig, scan_cleanup_items: bool) -> DockerDiscovery {
    let Some(binary) = find_docker_binary() else {
        return unavailable_discovery(
            None,
            "未检测到 Docker CLI（支持 Docker Desktop / OrbStack / Colima / Rancher Desktop）",
        );
    };

    let info_out = run_docker(
        &binary,
        &["info", "--format", "{{.OperatingSystem}}|{{.Name}}"],
        DOCKER_PROBE_TIMEOUT,
    )
    .await;
    let Ok(info_stdout) = info_out else {
        return unavailable_discovery(
            Some(binary),
            "Docker 守护进程未运行，启动 Docker Desktop / OrbStack / Colima 后可扫描瘦身",
        );
    };

    let runtime_name = detect_runtime_name(&info_stdout);
    let containers = list_containers(&binary).await;
    let container_ids: Vec<String> = containers.iter().map(|c| c.id.clone()).collect();
    let inspected = inspect_containers(&binary, &container_ids).await;
    let inspect_failed = !containers.is_empty() && inspected.is_empty();
    let usage = collect_usage_refs(&containers, &inspected);

    if !scan_cleanup_items || inspect_failed {
        let note = inspect_failed.then(|| {
            "docker inspect 探测超时或失败，为防止误删挂载数据卷与在用镜像已自动跳过 Docker 瘦身扫描"
                .to_string()
        });
        return DockerDiscovery {
            binary: Some(binary),
            available: true,
            runtime_name: Some(runtime_name),
            status_note: note,
            bind_mounts: usage.bind_mounts,
            items: Vec::new(),
        };
    }

    let items =
        scan_docker_cleanup_items(&binary, &runtime_name, config, &containers, &usage).await;

    DockerDiscovery {
        binary: Some(binary),
        available: true,
        runtime_name: Some(runtime_name),
        status_note: None,
        bind_mounts: usage.bind_mounts,
        items,
    }
}

/// 扫描并汇总闲置镜像、孤立数据卷、长期停止容器及构建缓存清理项。
async fn scan_docker_cleanup_items(
    binary: &std::path::Path,
    runtime_name: &str,
    config: &CleanupConfig,
    containers: &[DockerPsRow],
    usage: &DockerUsageRefs,
) -> Vec<CleanupItem> {
    let ctx = DockerItemContext {
        runtime_name,
        config,
        now: now_epoch_secs(),
    };
    let (volume_sizes, build_cache_reclaimable) = query_system_df(binary).await;
    let images = list_images(binary).await;
    let volumes = list_volumes(binary).await;

    let mut items = Vec::new();
    items.extend(collect_unused_image_items(images, usage, &ctx));
    items.extend(collect_unused_volume_items(
        volumes,
        &volume_sizes,
        usage,
        &ctx,
    ));
    items.extend(collect_stopped_container_items(containers, &ctx));
    if let Some(cache_item) = build_build_cache_item(build_cache_reclaimable, &ctx) {
        items.push(cache_item);
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

/// 安全执行单条 Docker 命令行清理动作并返回结果。
pub async fn execute_docker_action(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let Some(binary) = find_docker_binary() else {
        return action_failure(&request.item_id, "未找到 Docker CLI");
    };

    let resource = request.resource_id.trim();
    if request.action != CleanupActionKind::DockerBuildCachePrune
        && !is_valid_docker_resource_id(resource)
    {
        return action_failure(
            &request.item_id,
            format!("无效的 Docker 资源标识：{resource}"),
        );
    }

    let Some(args) = resolve_docker_action_args(request.action, resource) else {
        return action_failure(&request.item_id, "不支持的 Docker 清理动作类型");
    };

    match run_docker(&binary, &args, DOCKER_ACTION_TIMEOUT).await {
        Ok(stdout) => {
            let trimmed = stdout.trim();
            CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: true,
                reclaimed_bytes: 0,
                message: if trimmed.is_empty() {
                    "Docker 资源已清理".to_string()
                } else {
                    trimmed.lines().last().unwrap_or(trimmed).to_string()
                },
            }
        }
        Err(err) if is_docker_already_gone_error(&err) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: true,
            reclaimed_bytes: 0,
            message: "目标此前已移除，已自动同步".to_string(),
        },
        Err(err) => action_failure(&request.item_id, err),
    }
}

/// 校验 Docker 镜像、容器或卷标识仅包含安全允许字符且不含路径穿越。
fn is_valid_docker_resource_id(resource: &str) -> bool {
    !resource.is_empty()
        && resource.len() <= 256
        && !resource.starts_with('-')
        && !resource.starts_with('.')
        && !resource.contains("..")
        && resource.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'@' | b'-')
        })
}

/// 判断 Docker CLI 错误输出是否表明目标镜像、容器或卷已不存在。
fn is_docker_already_gone_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("no such image")
        || lower.contains("no such container")
        || lower.contains("no such volume")
        || lower.contains("not found")
}

/// 构造运行时不可用时的默认探测结果。
fn unavailable_discovery(binary: Option<PathBuf>, note: &str) -> DockerDiscovery {
    DockerDiscovery {
        binary,
        available: false,
        runtime_name: None,
        status_note: Some(note.to_string()),
        bind_mounts: Vec::new(),
        items: Vec::new(),
    }
}

/// 构造执行失败时的统一清理动作结果。
fn action_failure(item_id: &str, message: impl Into<String>) -> CleanupActionOutcome {
    CleanupActionOutcome {
        item_id: item_id.to_string(),
        succeeded: false,
        reclaimed_bytes: 0,
        message: message.into(),
    }
}

/// 将清理动作类型与资源标识映射为对应的 Docker 命令参数。
fn resolve_docker_action_args(action: CleanupActionKind, resource: &str) -> Option<Vec<&str>> {
    match action {
        CleanupActionKind::DockerImageRemove => Some(vec!["image", "rm", resource]),
        CleanupActionKind::DockerVolumeRemove => Some(vec!["volume", "rm", resource]),
        CleanupActionKind::DockerContainerRemove => Some(vec!["rm", resource]),
        CleanupActionKind::DockerBuildCachePrune => Some(vec!["builder", "prune", "--force"]),
        _ => None,
    }
}

/// 汇总所有容器引用的镜像标识、数据卷名称与宿主机挂载路径。
fn collect_usage_refs(
    containers: &[DockerPsRow],
    inspected: &[DockerInspectContainer],
) -> DockerUsageRefs {
    let mut used_image_ids: HashSet<String> = HashSet::new();
    let mut used_image_refs: HashSet<String> = HashSet::new();
    let mut used_volumes: HashSet<String> = HashSet::new();
    let mut bind_mounts: Vec<(String, PathBuf)> = Vec::new();

    for c in containers {
        used_image_refs.insert(c.image.clone());
    }
    for info in inspected {
        record_inspected_image_ids(&info.image, &mut used_image_ids);
        record_inspected_mounts(info, &mut used_volumes, &mut bind_mounts);
    }

    DockerUsageRefs {
        used_image_ids,
        used_image_refs,
        used_volumes,
        bind_mounts,
    }
}

/// 提取单个容器详情中的完整及短格式镜像摘要标识。
fn record_inspected_image_ids(image_id: &str, used_image_ids: &mut HashSet<String>) {
    if image_id.is_empty() {
        return;
    }
    used_image_ids.insert(image_id.to_string());
    if let Some(stripped) = image_id.strip_prefix("sha256:") {
        used_image_ids.insert(stripped.to_string());
        if stripped.len() >= 12 {
            used_image_ids.insert(stripped[..12].to_string());
        }
    }
}

/// 提取单个容器详情中的命名数据卷引用与宿主机绑定挂载目录。
fn record_inspected_mounts(
    info: &DockerInspectContainer,
    used_volumes: &mut HashSet<String>,
    bind_mounts: &mut Vec<(String, PathBuf)>,
) {
    let cname = info.name.trim_start_matches('/').to_string();
    for mount in &info.mounts {
        match mount.mount_type.as_str() {
            "volume" if !mount.name.is_empty() => {
                used_volumes.insert(mount.name.clone());
            }
            "bind" if !mount.source.is_empty() => {
                bind_mounts.push((cname.clone(), PathBuf::from(&mount.source)));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "docker_tests.rs"]
mod tests;
