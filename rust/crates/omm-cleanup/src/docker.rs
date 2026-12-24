use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{days_since, now_epoch_secs};
use serde::Deserialize;
use tokio::process::Command;
use tokio::time::timeout;

const DOCKER_CMD_TIMEOUT: Duration = Duration::from_secs(12);
const DOCKER_ACTION_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct DockerDiscovery {
    pub binary: Option<PathBuf>,
    pub available: bool,
    pub runtime_name: Option<String>,
    pub status_note: Option<String>,
    pub bind_mounts: Vec<(String, PathBuf)>,
    pub items: Vec<CleanupItem>,
}

/// Discovers Docker runtime, collects container bind mounts (to protect active local projects),
/// and scans dangling/stale images, unreferenced volumes, stopped containers, and BuildKit cache.
pub async fn scan_docker(config: &CleanupConfig, scan_cleanup_items: bool) -> DockerDiscovery {
    let Some(binary) = find_docker_binary() else {
        return DockerDiscovery {
            binary: None,
            available: false,
            runtime_name: None,
            status_note: Some(
                "未检测到 Docker CLI（支持 Docker Desktop / OrbStack / Colima / Rancher Desktop）"
                    .into(),
            ),
            bind_mounts: Vec::new(),
            items: Vec::new(),
        };
    };

    // Probe daemon health & runtime name
    let info_out = run_docker(
        &binary,
        &["info", "--format", "{{.OperatingSystem}}|{{.Name}}"],
        Duration::from_secs(5),
    )
    .await;
    let Ok(info_stdout) = info_out else {
        return DockerDiscovery {
            binary: Some(binary),
            available: false,
            runtime_name: None,
            status_note: Some(
                "Docker 守护进程未运行，启动 Docker Desktop / OrbStack / Colima 后可扫描瘦身"
                    .into(),
            ),
            bind_mounts: Vec::new(),
            items: Vec::new(),
        };
    };

    let runtime_name = detect_runtime_name(&info_stdout);
    let now = now_epoch_secs();

    // 1. Enumerate all containers (running + stopped)
    let containers = list_containers(&binary).await;
    let container_ids: Vec<String> = containers.iter().map(|c| c.id.clone()).collect();

    // 2. Inspect containers for exact image SHA IDs, mounted volume names, and bind mounts
    let inspected = inspect_containers(&binary, &container_ids).await;
    let mut used_image_ids: HashSet<String> = HashSet::new();
    let mut used_image_refs: HashSet<String> = HashSet::new();
    let mut used_volumes: HashSet<String> = HashSet::new();
    let mut bind_mounts: Vec<(String, PathBuf)> = Vec::new();

    for c in &containers {
        used_image_refs.insert(c.image.clone());
    }
    for info in &inspected {
        let cname = info.name.trim_start_matches('/').to_string();
        if !info.image.is_empty() {
            used_image_ids.insert(info.image.clone());
            if let Some(stripped) = info.image.strip_prefix("sha256:") {
                used_image_ids.insert(stripped.to_string());
                if stripped.len() >= 12 {
                    used_image_ids.insert(stripped[..12].to_string());
                }
            }
        }
        for m in &info.mounts {
            match m.mount_type.as_str() {
                "volume" => {
                    if !m.name.is_empty() {
                        used_volumes.insert(m.name.clone());
                    }
                }
                "bind" if !m.source.is_empty() => {
                    bind_mounts.push((cname.clone(), PathBuf::from(&m.source)));
                }
                _ => {}
            }
        }
    }

    if !scan_cleanup_items {
        return DockerDiscovery {
            binary: Some(binary),
            available: true,
            runtime_name: Some(runtime_name),
            status_note: None,
            bind_mounts,
            items: Vec::new(),
        };
    }

    let mut items = Vec::new();

    // 3. Parse `docker system df` summary (Build Cache & Volume sizes)
    let (volume_sizes, build_cache_reclaimable) = query_system_df(&binary).await;

    // 4. Scan Images
    let images = list_images(&binary).await;
    let mut seen_image_ids = HashSet::new();
    for img in images {
        if !seen_image_ids.insert(img.id.clone()) {
            continue;
        }
        let short_id = img
            .id
            .strip_prefix("sha256:")
            .unwrap_or(&img.id)
            .chars()
            .take(12)
            .collect::<String>();
        let resource_id = img.id.clone();
        if config.is_ignored(&resource_id) || config.is_ignored(&short_id) {
            continue;
        }

        let repo_tag = format!("{}:{}", img.repository, img.tag);
        let is_referenced = used_image_ids.contains(&img.id)
            || used_image_ids.contains(&short_id)
            || used_image_refs.contains(&repo_tag)
            || used_image_refs.contains(&img.repository)
            || used_image_refs.contains(&short_id);

        if is_referenced {
            continue;
        }

        let is_dangling = img.repository == "<none>" && img.tag == "<none>";
        let created_epoch = parse_docker_timestamp(&img.created_at);
        let inactive = created_epoch.map(|ts| days_since(ts, now));
        let size_bytes = parse_human_size(&img.size);

        if !is_dangling && inactive.unwrap_or(0) < config.docker_unused_days {
            continue;
        }

        let title = if is_dangling {
            format!("悬空镜像 <none> ({short_id})")
        } else {
            repo_tag.clone()
        };

        let reason = if is_dangling {
            "无标签且不被任何容器依赖的悬空镜像层（Dangling Image），可安全移除".to_string()
        } else {
            format!(
                "不被任何容器（含已停止容器）依赖，且已创建 {} 天未更新（阈值 {} 天）",
                inactive.unwrap_or(0),
                config.docker_unused_days
            )
        };

        items.push(CleanupItem {
            id: format!("docker:image:{short_id}"),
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
            risk: CleanupRiskLevel::Safe,
            action: CleanupActionKind::DockerImageRemove,
            recommended_selected: true,
            reason,
            rebuild_hint: Some(
                "若后续需要，可通过 `docker pull` 或重新 `docker build` 恢复（清理不可移入废纸篓）"
                    .to_string(),
            ),
            group_id: Some("docker:images".to_string()),
            group_title: Some(format!("Docker 闲置镜像（{runtime_name}）")),
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![
                format!("运行时：{runtime_name}"),
                format!("Image ID：{short_id}"),
                format!("创建时间：{}", img.created_at),
                "容器依赖数：0".to_string(),
            ],
        });
    }

    // 5. Scan Unreferenced Volumes (ALWAYS ReviewRequired, never pre-selected)
    let volumes = list_volumes(&binary).await;
    for vol in volumes {
        if used_volumes.contains(&vol.name) || config.is_ignored(&vol.name) {
            continue;
        }
        let size_bytes = volume_sizes.get(&vol.name).copied().unwrap_or(0);
        let short_name = if vol.name.len() > 24 && vol.name.chars().all(|c| c.is_ascii_hexdigit()) {
            format!("匿名卷 {}…", &vol.name[..12])
        } else {
            vol.name.clone()
        };

        items.push(CleanupItem {
            id: format!("docker:volume:{}", vol.name),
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
            rebuild_hint: Some("警告：Docker 数据卷删除不可撤销，无法从废纸篓找回，请确认已备份关键数据".to_string()),
            group_id: Some("docker:volumes".to_string()),
            group_title: Some(format!("Docker 孤立数据卷（{runtime_name}）")),
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![
                format!("运行时：{runtime_name}"),
                format!("Volume 名称：{}", vol.name),
                format!("驱动：{}", vol.driver),
                "容器挂载数：0".to_string(),
            ],
        });
    }

    // 6. Long-stopped Containers (ReviewRequired)
    for c in &containers {
        let state = c.state.to_lowercase();
        if state != "exited" && state != "created" {
            continue;
        }
        if config.is_ignored(&c.id) || config.is_ignored(&c.names) {
            continue;
        }
        let created_epoch = parse_docker_timestamp(&c.created_at);
        let inactive = created_epoch.map(|ts| days_since(ts, now));
        if inactive.unwrap_or(0) < config.docker_unused_days {
            continue;
        }
        let short_id: String = c.id.chars().take(12).collect();
        let writable_size = parse_container_writable_size(&c.size);

        items.push(CleanupItem {
            id: format!("docker:container:{short_id}"),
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
            group_title: Some(format!("Docker 长期停止容器（{runtime_name}）")),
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

    // 7. BuildKit / Buildx Build Cache (Safe when >= 10 MB)
    if build_cache_reclaimable >= 10 * 1_048_576 && !config.is_ignored("docker:build_cache") {
        items.push(CleanupItem {
            id: "docker:build_cache".to_string(),
            category: CleanupCategory::DockerSlimming,
            subcategory: "BuildKit 构建缓存".to_string(),
            title: "Docker Buildx / BuildKit 构建缓存".to_string(),
            target_path: "docker://build-cache".to_string(),
            resource_id: "docker:build_cache".to_string(),
            size_bytes: build_cache_reclaimable,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::Safe,
            action: CleanupActionKind::DockerBuildCachePrune,
            recommended_selected: true,
            reason: "镜像构建阶段产生的可回收缓存层，清理不影响任何已构建镜像和运行容器"
                .to_string(),
            rebuild_hint: Some("下次执行 `docker build` 时会自动按需重新缓存层".to_string()),
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![
                format!("运行时：{runtime_name}"),
                "执行命令：docker builder prune --force".to_string(),
            ],
        });
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });

    DockerDiscovery {
        binary: Some(binary),
        available: true,
        runtime_name: Some(runtime_name),
        status_note: None,
        bind_mounts,
        items,
    }
}

/// Executes a single Docker CLI cleanup action safely.
pub async fn execute_docker_action(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let Some(binary) = find_docker_binary() else {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: "未找到 Docker CLI".to_string(),
        };
    };

    let resource = request.resource_id.trim();
    if request.action != CleanupActionKind::DockerBuildCachePrune
        && (resource.is_empty() || resource.starts_with('-'))
    {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("无效的 Docker 资源标识：{resource}"),
        };
    }

    let args: Vec<&str> = match request.action {
        CleanupActionKind::DockerImageRemove => vec!["image", "rm", resource],
        CleanupActionKind::DockerVolumeRemove => vec!["volume", "rm", resource],
        CleanupActionKind::DockerContainerRemove => vec!["rm", resource],
        CleanupActionKind::DockerBuildCachePrune => vec!["builder", "prune", "--force"],
        _ => {
            return CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: false,
                reclaimed_bytes: 0,
                message: "不支持的 Docker 清理动作类型".to_string(),
            };
        }
    };

    match run_docker(&binary, &args, DOCKER_ACTION_TIMEOUT).await {
        Ok(stdout) => {
            let trimmed = stdout.trim();
            CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: true,
                reclaimed_bytes: 0, // Caller tracks scanned estimate
                message: if trimmed.is_empty() {
                    "Docker 资源已清理".to_string()
                } else {
                    trimmed.lines().last().unwrap_or(trimmed).to_string()
                },
            }
        }
        Err(err) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: err,
        },
    }
}

pub fn find_docker_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("docker");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let mut fallbacks = vec![
        PathBuf::from("/opt/homebrew/bin/docker"),
        PathBuf::from("/usr/local/bin/docker"),
        PathBuf::from("/Applications/Docker.app/Contents/Resources/bin/docker"),
        PathBuf::from("/Applications/OrbStack.app/Contents/MacOS/xbin/docker"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home);
        fallbacks.push(h.join(".orbstack/bin/docker"));
        fallbacks.push(h.join(".rd/bin/docker"));
    }

    fallbacks.into_iter().find(|p| p.is_file())
}

async fn run_docker(binary: &Path, args: &[&str], limit: Duration) -> Result<String, String> {
    let fut = Command::new(binary).args(args).output();
    let output = timeout(limit, fut)
        .await
        .map_err(|_| format!("执行 docker {} 超时", args.join(" ")))?
        .map_err(|e| format!("启动 docker 失败：{e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("docker {} 返回非零状态 {}", args.join(" "), output.status)
        } else {
            stderr
        })
    }
}

fn detect_runtime_name(info_line: &str) -> String {
    let lower = info_line.to_lowercase();
    if lower.contains("orbstack") {
        "OrbStack".to_string()
    } else if lower.contains("docker desktop") {
        "Docker Desktop".to_string()
    } else if lower.contains("colima") {
        "Colima".to_string()
    } else if lower.contains("rancher") {
        "Rancher Desktop".to_string()
    } else if lower.contains("lima") {
        "Lima".to_string()
    } else {
        "Docker".to_string()
    }
}

#[derive(Debug, Deserialize)]
struct DockerPsRow {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "Names", default)]
    names: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "CreatedAt", default)]
    created_at: String,
    #[serde(rename = "Size", default)]
    size: String,
}

#[derive(Debug, Deserialize)]
struct DockerInspectContainer {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "Mounts", default)]
    mounts: Vec<DockerInspectMount>,
}

#[derive(Debug, Deserialize)]
struct DockerInspectMount {
    #[serde(rename = "Type", default)]
    mount_type: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Source", default)]
    source: String,
}

#[derive(Debug, Deserialize)]
struct DockerImageRow {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Repository", default)]
    repository: String,
    #[serde(rename = "Tag", default)]
    tag: String,
    #[serde(rename = "Size", default)]
    size: String,
    #[serde(rename = "CreatedAt", default)]
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct DockerVolumeRow {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Driver", default)]
    driver: String,
}

#[derive(Debug, Deserialize)]
struct DockerSystemDfRow {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Reclaimable", default)]
    reclaimable: String,
    #[serde(rename = "Size", default)]
    size: String,
}

async fn list_containers(binary: &Path) -> Vec<DockerPsRow> {
    let Ok(out) = run_docker(
        binary,
        &["ps", "-a", "--no-trunc", "--size", "--format", "{{json .}}"],
        DOCKER_CMD_TIMEOUT,
    )
    .await
    else {
        return Vec::new();
    };

    out.lines()
        .filter_map(|line| serde_json::from_str::<DockerPsRow>(line).ok())
        .collect()
}

async fn inspect_containers(binary: &Path, ids: &[String]) -> Vec<DockerInspectContainer> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut args = vec!["inspect"];
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    args.extend(refs);

    let Ok(out) = run_docker(binary, &args, DOCKER_CMD_TIMEOUT).await else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<DockerInspectContainer>>(&out).unwrap_or_default()
}

async fn list_images(binary: &Path) -> Vec<DockerImageRow> {
    let Ok(out) = run_docker(
        binary,
        &["images", "--no-trunc", "--format", "{{json .}}"],
        DOCKER_CMD_TIMEOUT,
    )
    .await
    else {
        return Vec::new();
    };

    out.lines()
        .filter_map(|line| serde_json::from_str::<DockerImageRow>(line).ok())
        .collect()
}

async fn list_volumes(binary: &Path) -> Vec<DockerVolumeRow> {
    let Ok(out) = run_docker(
        binary,
        &["volume", "ls", "--format", "{{json .}}"],
        DOCKER_CMD_TIMEOUT,
    )
    .await
    else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|line| serde_json::from_str::<DockerVolumeRow>(line).ok())
        .collect()
}

async fn query_system_df(binary: &Path) -> (HashMap<String, u64>, u64) {
    let mut volume_sizes = HashMap::new();
    let mut build_cache_reclaimable = 0u64;

    if let Ok(df_json) = run_docker(
        binary,
        &["system", "df", "--format", "{{json .}}"],
        DOCKER_CMD_TIMEOUT,
    )
    .await
    {
        for line in df_json.lines() {
            if let Ok(row) = serde_json::from_str::<DockerSystemDfRow>(line)
                && row.kind.to_lowercase().contains("build")
            {
                let size_token = row
                    .reclaimable
                    .split_whitespace()
                    .next()
                    .unwrap_or(&row.size);
                build_cache_reclaimable = parse_human_size(size_token);
            }
        }
    }

    // Parse `docker system df -v` volume table for per-volume size
    if let Ok(df_verbose) = run_docker(binary, &["system", "df", "-v"], DOCKER_CMD_TIMEOUT).await {
        let mut in_volumes_section = false;
        for line in df_verbose.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Local Volumes space usage") {
                in_volumes_section = true;
                continue;
            }
            if in_volumes_section {
                if trimmed.is_empty() || trimmed.starts_with("Build cache") {
                    if trimmed.starts_with("Build cache") {
                        break;
                    }
                    continue;
                }
                if trimmed.starts_with("VOLUME NAME") {
                    continue;
                }
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if cols.len() >= 3 {
                    let vol_name = cols[0].to_string();
                    let size_val = parse_human_size(cols[2]);
                    volume_sizes.insert(vol_name, size_val);
                }
            }
        }
    }

    (volume_sizes, build_cache_reclaimable)
}

fn parse_container_writable_size(raw: &str) -> u64 {
    // Format like "12.4MB (virtual 245MB)" -> extract writable layer "12.4MB"
    let first = raw.split_whitespace().next().unwrap_or("0B");
    parse_human_size(first)
}

/// Parses human-readable Docker / Ollama byte sizes (e.g. "1.25GB", "450 MB", "12.4kB", "812B", "2.1GiB").
pub fn parse_human_size(raw: &str) -> u64 {
    let s = raw.trim().replace(',', "");
    if s.is_empty() {
        return 0;
    }

    let split_idx = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let num: f64 = s[..split_idx].trim().parse().unwrap_or(0.0);
    let unit = s[split_idx..].trim().to_ascii_lowercase();

    let multiplier: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" | "k" => 1_000.0,
        "kib" => 1_024.0,
        "mb" | "m" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" | "g" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" | "t" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };

    (num * multiplier).max(0.0) as u64
}

/// Parses Docker timestamps like `"2025-11-12 08:14:22 +0800 CST"` or RFC3339 `"2025-11-12T08:14:22Z"` to Unix epoch seconds.
pub fn parse_docker_timestamp(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 {
        return None;
    }
    let date_part = &trimmed[0..10];
    let time_part = &trimmed[11..19];
    let mut d_iter = date_part.split('-');
    let year: i64 = d_iter.next()?.parse().ok()?;
    let month: u32 = d_iter.next()?.parse().ok()?;
    let day: u32 = d_iter.next()?.parse().ok()?;

    let mut t_iter = time_part.split(':');
    let hour: i64 = t_iter.next()?.parse().ok()?;
    let min: i64 = t_iter.next()?.parse().ok()?;
    let sec: i64 = t_iter.next()?.parse().ok()?;

    let days = days_from_civil(year, month, day)?;
    let mut epoch = days * 86_400 + hour * 3600 + min * 60 + sec;

    // Optional timezone offset like +0800 / -0500 / +08:00
    let rest = trimmed[19..].trim();
    if let Some(sign) = rest.chars().next().filter(|c| *c == '+' || *c == '-') {
        let digits: String = rest[1..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == ':')
            .collect();
        let clean = digits.replace(':', "");
        if clean.len() >= 4
            && let (Ok(oh), Ok(om)) = (clean[0..2].parse::<i64>(), clean[2..4].parse::<i64>())
        {
            let offset_secs = oh * 3600 + om * 60;
            if sign == '+' {
                epoch -= offset_secs;
            } else {
                epoch += offset_secs;
            }
        }
    }

    Some(epoch)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_sizes_accurately() {
        assert_eq!(parse_human_size("0B"), 0);
        assert_eq!(parse_human_size("512B"), 512);
        assert_eq!(parse_human_size("12.5kB"), 12_500);
        assert_eq!(parse_human_size("250MB"), 250_000_000);
        assert_eq!(parse_human_size("1.5GB"), 1_500_000_000);
        assert_eq!(parse_human_size("2GiB"), 2_147_483_648);
    }

    #[test]
    fn parses_docker_timestamps_with_timezone() {
        let utc = parse_docker_timestamp("2025-01-01T00:00:00Z").unwrap();
        assert_eq!(utc, 1_735_689_600);
        let cst = parse_docker_timestamp("2025-01-01 08:00:00 +0800 CST").unwrap();
        assert_eq!(cst, utc);
    }
}
