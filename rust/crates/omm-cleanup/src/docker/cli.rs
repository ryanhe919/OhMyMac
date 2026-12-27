//! Docker 命令行查找、超时执行与运行时资源元信息查询。

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use tokio::process::Command;
use tokio::time::timeout;

use super::parser::parse_human_size;

pub(super) const DOCKER_PROBE_TIMEOUT: Duration = Duration::from_secs(5); // 守护进程连通性探测超时时间
pub(super) const DOCKER_CMD_TIMEOUT: Duration = Duration::from_secs(12); // 只读查询命令执行超时时间
pub(super) const DOCKER_ACTION_TIMEOUT: Duration = Duration::from_secs(60); // 资源删除命令执行超时时间

/// 表示容器列表查询返回的单条容器摘要信息。
#[derive(Debug, Deserialize)]
pub(super) struct DockerPsRow {
    #[serde(rename = "ID", default)]
    pub(super) id: String,
    #[serde(rename = "Image", default)]
    pub(super) image: String,
    #[serde(rename = "Names", default)]
    pub(super) names: String,
    #[serde(rename = "State", default)]
    pub(super) state: String,
    #[serde(rename = "Status", default)]
    pub(super) status: String,
    #[serde(rename = "CreatedAt", default)]
    pub(super) created_at: String,
    #[serde(rename = "Size", default)]
    pub(super) size: String,
}

/// 表示容器详情查询返回的名称、镜像及挂载列表。
#[derive(Debug, Deserialize)]
pub(super) struct DockerInspectContainer {
    #[serde(rename = "Name", default)]
    pub(super) name: String,
    #[serde(rename = "Image", default)]
    pub(super) image: String,
    #[serde(rename = "Mounts", default)]
    pub(super) mounts: Vec<DockerInspectMount>,
}

/// 表示容器详情中的单个挂载点配置记录。
#[derive(Debug, Deserialize)]
pub(super) struct DockerInspectMount {
    #[serde(rename = "Type", default)]
    pub(super) mount_type: String,
    #[serde(rename = "Name", default)]
    pub(super) name: String,
    #[serde(rename = "Source", default)]
    pub(super) source: String,
}

/// 表示本地镜像列表查询返回的单条镜像记录。
#[derive(Debug, Deserialize)]
pub(super) struct DockerImageRow {
    #[serde(rename = "ID", default)]
    pub(super) id: String,
    #[serde(rename = "Repository", default)]
    pub(super) repository: String,
    #[serde(rename = "Tag", default)]
    pub(super) tag: String,
    #[serde(rename = "Size", default)]
    pub(super) size: String,
    #[serde(rename = "CreatedAt", default)]
    pub(super) created_at: String,
}

/// 表示本地数据卷列表查询返回的单条卷记录。
#[derive(Debug, Deserialize)]
pub(super) struct DockerVolumeRow {
    #[serde(rename = "Name", default)]
    pub(super) name: String,
    #[serde(rename = "Driver", default)]
    pub(super) driver: String,
}

/// 表示系统空间汇总查询返回的单类资源容量行。
#[derive(Debug, Deserialize)]
struct DockerSystemDfRow {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Reclaimable", default)]
    reclaimable: String,
    #[serde(rename = "Size", default)]
    size: String,
}

/// 在环境变量与常见桌面运行时安装目录中安全查找非全局可写的 Docker 可执行文件。
pub fn find_docker_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !is_safe_executable_dir(&dir) {
                continue;
            }
            let candidate = dir.join("docker");
            if is_safe_executable_file(&candidate) {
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

    fallbacks.into_iter().find(|p| is_safe_executable_file(p))
}

/// 校验 `$PATH` 搜索目录为绝对路径且不具备全局写权限。
fn is_safe_executable_dir(dir: &Path) -> bool {
    if !dir.is_absolute() {
        return false;
    }
    let Ok(meta) = std::fs::metadata(dir) else {
        return false;
    };
    meta.is_dir() && (meta.permissions().mode() & 0o002) == 0
}

/// 校验候选可执行文件存在、具备执行位且不具备全局写权限。
fn is_safe_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let mode = meta.permissions().mode();
    meta.is_file() && (mode & 0o111) != 0 && (mode & 0o002) == 0
}

/// 在指定超时限制内执行 Docker 子命令并返回标准输出文本（超时或取消时立即终止子进程）。
pub(super) async fn run_docker(
    binary: &Path,
    args: &[&str],
    limit: Duration,
) -> Result<String, String> {
    let mut cmd = Command::new(binary);
    cmd.args(args).kill_on_drop(true);
    let output = timeout(limit, cmd.output())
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

/// 根据守护进程信息文本识别当前连接的 Docker 运行时发行名称。
pub(super) fn detect_runtime_name(info_line: &str) -> String {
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

/// 枚举本机所有运行中与已停止的容器列表。
pub(super) async fn list_containers(binary: &Path) -> Vec<DockerPsRow> {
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

/// 批量查询指定容器集合的详细配置与挂载信息。
pub(super) async fn inspect_containers(
    binary: &Path,
    ids: &[String],
) -> Vec<DockerInspectContainer> {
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

/// 枚举本机所有已拉取或构建的镜像记录。
pub(super) async fn list_images(binary: &Path) -> Vec<DockerImageRow> {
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

/// 枚举本机所有命名与匿名数据卷记录。
pub(super) async fn list_volumes(binary: &Path) -> Vec<DockerVolumeRow> {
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

/// 查询各数据卷磁盘占用与可回收构建缓存总字节数。
pub(super) async fn query_system_df(binary: &Path) -> (HashMap<String, u64>, u64) {
    let build_cache_reclaimable = query_build_cache_reclaimable(binary).await;
    let volume_sizes = query_verbose_volume_sizes(binary).await;
    (volume_sizes, build_cache_reclaimable)
}

/// 查询构建缓存分类的可回收字节数。
async fn query_build_cache_reclaimable(binary: &Path) -> u64 {
    let Ok(df_json) = run_docker(
        binary,
        &["system", "df", "--format", "{{json .}}"],
        DOCKER_CMD_TIMEOUT,
    )
    .await
    else {
        return 0;
    };

    let mut reclaimable = 0u64;
    for line in df_json.lines() {
        if let Ok(row) = serde_json::from_str::<DockerSystemDfRow>(line)
            && row.kind.to_lowercase().contains("build")
        {
            let size_token = row
                .reclaimable
                .split_whitespace()
                .next()
                .unwrap_or(&row.size);
            reclaimable = parse_human_size(size_token);
        }
    }
    reclaimable
}

/// 查询各本地数据卷对应的空间占用字节映射表。
async fn query_verbose_volume_sizes(binary: &Path) -> HashMap<String, u64> {
    let Ok(df_verbose) = run_docker(binary, &["system", "df", "-v"], DOCKER_CMD_TIMEOUT).await
    else {
        return HashMap::new();
    };
    parse_verbose_volume_sizes(&df_verbose)
}

/// 解析详细空间报告文本中的本地数据卷体积表格。
fn parse_verbose_volume_sizes(df_verbose: &str) -> HashMap<String, u64> {
    let mut volume_sizes = HashMap::new();
    let mut in_volumes_section = false;

    for line in df_verbose.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Local Volumes space usage") {
            in_volumes_section = true;
            continue;
        }
        if !in_volumes_section {
            continue;
        }
        if trimmed.starts_with("Build cache") {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with("VOLUME NAME") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 3 {
            volume_sizes.insert(cols[0].to_string(), parse_human_size(cols[2]));
        }
    }
    volume_sizes
}
