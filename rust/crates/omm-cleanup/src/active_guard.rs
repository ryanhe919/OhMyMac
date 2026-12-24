//! 活跃进程、常驻服务与容器挂载路径的保护状态采集与匹配。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXCLUDED_SYSTEM_ROOTS: &[&str] = &[
    // 排除匹配过宽的系统根目录路径
    "/",
    "/Users",
    "/Applications",
    "/tmp",
    "/private/tmp",
    "/var",
];

const EXCLUDED_SYSTEM_PREFIXES: &[&str] = &[
    // 排除系统内置库与框架目录前缀
    "/System/",
    "/usr/lib/",
    "/usr/libexec/",
    "/Library/Apple/",
];

/// 描述被活跃进程、系统服务、定时任务或容器引用的路径信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePathReference {
    pub path: PathBuf,
    pub canonical_path: Option<PathBuf>,
    pub source_description: String,
}

/// 某一时刻系统活跃进程、常驻服务与容器挂载路径的保护快照。
#[derive(Debug, Default, Clone)]
pub struct ActiveUsageSnapshot {
    references: Vec<ActivePathReference>,
}

impl ActiveUsageSnapshot {
    /// 采集当前系统的活跃进程、常驻服务、定时任务及容器挂载路径快照。
    pub fn collect(docker_bind_mounts: Vec<(String, PathBuf)>) -> Self {
        let mut refs = Vec::new();
        collect_running_processes(&mut refs);
        collect_lsof_cwd_and_txt(&mut refs);
        collect_launchd_services(&mut refs);
        collect_crontab_paths(&mut refs);

        for (container_name, mount_path) in docker_bind_mounts {
            push_reference(
                &mut refs,
                mount_path,
                format!("Docker 容器「{container_name}」挂载目录"),
            );
        }

        Self { references: refs }
    }

    /// 根据显式路径引用列表构建确定性的活跃占用快照。
    pub fn from_references(entries: Vec<(PathBuf, String)>) -> Self {
        let mut refs = Vec::new();
        for (path, desc) in entries {
            push_reference(&mut refs, path, desc);
        }
        Self { references: refs }
    }

    /// 检查目标产物路径或其所属项目根目录是否受活跃占用保护。
    pub fn check_protection(
        &self,
        project_root: Option<&Path>,
        artifact_path: &Path,
    ) -> Option<String> {
        let artifact_canon = fs::canonicalize(artifact_path).ok();
        let project_canon = project_root.and_then(|p| fs::canonicalize(p).ok());

        for entry in &self.references {
            if path_matches_scope(
                &entry.path,
                entry.canonical_path.as_deref(),
                artifact_path,
                artifact_canon.as_deref(),
            ) {
                return Some(format!("依赖目录正在被使用：{}", entry.source_description));
            }

            if let Some(root) = project_root
                && path_matches_scope(
                    &entry.path,
                    entry.canonical_path.as_deref(),
                    root,
                    project_canon.as_deref(),
                )
            {
                return Some(format!(
                    "项目为运行中/常驻服务：{}",
                    entry.source_description
                ));
            }
        }
        None
    }

    /// 检查单个独立目录路径是否正在被活跃进程或服务使用。
    pub fn is_path_in_use(&self, path: &Path) -> Option<String> {
        self.check_protection(None, path)
    }
}

/// 判断活跃路径是否命中或位于指定作用域目录内。
fn path_matches_scope(
    active_raw: &Path,
    active_canon: Option<&Path>,
    scope_raw: &Path,
    scope_canon: Option<&Path>,
) -> bool {
    if active_raw == scope_raw || active_raw.starts_with(scope_raw) {
        return true;
    }
    if let (Some(a), Some(s)) = (active_canon, scope_canon)
        && (a == s || a.starts_with(s))
    {
        return true;
    }
    false
}

/// 过滤无效或过宽的路径并向引用列表追加一条活跃路径记录。
fn push_reference(refs: &mut Vec<ActivePathReference>, path: PathBuf, source_description: String) {
    if !path.is_absolute() {
        return;
    }
    if EXCLUDED_SYSTEM_ROOTS
        .iter()
        .any(|root| path == Path::new(root))
    {
        return;
    }
    if let Some(home) = std::env::var_os("HOME")
        && path == home
    {
        return;
    }
    let canonical_path = fs::canonicalize(&path).ok();
    refs.push(ActivePathReference {
        path,
        canonical_path,
        source_description,
    });
}

/// 采集当前运行中进程命令行引用的绝对路径。
fn collect_running_processes(refs: &mut Vec<ActivePathReference>) {
    let Ok(output) = Command::new("/bin/ps")
        .args(["-axo", "pid=,comm=,args="])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }

    let current_pid = std::process::id().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        collect_process_line(line, &current_pid, refs);
    }
}

/// 解析单行进程信息并提取其中引用的路径记录。
fn collect_process_line(line: &str, current_pid: &str, refs: &mut Vec<ActivePathReference>) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(pid) = parts.next() else {
        return;
    };
    if pid == current_pid {
        return;
    }
    let Some(comm) = parts.next() else {
        return;
    };
    let proc_name = Path::new(comm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(comm);

    for token in trimmed.split_whitespace().skip(1) {
        for candidate in extract_paths_from_token(token) {
            push_reference(
                refs,
                candidate,
                format!("运行中进程 {proc_name} (PID {pid})"),
            );
        }
    }
}

/// 采集用户进程当前工作目录及已加载可执行与动态库路径。
fn collect_lsof_cwd_and_txt(refs: &mut Vec<ActivePathReference>) {
    let Ok(output) = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-d", "cwd,txt", "-F", "pcn"])
        .output()
    else {
        return;
    };

    let current_pid = std::process::id().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut active_pid = String::new();
    let mut active_cmd = String::new();

    for line in stdout.lines() {
        if let Some(pid) = line.strip_prefix('p') {
            active_pid = pid.to_string();
            active_cmd.clear();
        } else if let Some(cmd) = line.strip_prefix('c') {
            active_cmd = cmd.to_string();
        } else if let Some(name) = line.strip_prefix('n') {
            if active_pid == current_pid || !name.starts_with('/') {
                continue;
            }
            if EXCLUDED_SYSTEM_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
            {
                continue;
            }
            push_reference(
                refs,
                PathBuf::from(name),
                format!("进程 {active_cmd} (PID {active_pid}) 打开/映射文件"),
            );
        }
    }
}

/// 采集已启用的系统与用户常驻服务配置中引用的路径。
fn collect_launchd_services(refs: &mut Vec<ActivePathReference>) {
    let mut plist_dirs = vec![
        PathBuf::from("/Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        plist_dirs.push(PathBuf::from(home).join("Library/LaunchAgents"));
    }

    for dir in plist_dirs {
        collect_launchd_dir(&dir, refs);
    }
}

/// 遍历单个常驻服务配置目录并收集其中的有效路径引用。
fn collect_launchd_dir(dir: &Path, refs: &mut Vec<ActivePathReference>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("plist") {
            collect_launchd_plist(&path, refs);
        }
    }
}

/// 解析单个常驻服务配置文件并记录其工作目录与启动路径。
fn collect_launchd_plist(path: &Path, refs: &mut Vec<ActivePathReference>) {
    let Ok(val) = plist::Value::from_file(path) else {
        return;
    };
    let Some(dict) = val.as_dictionary() else {
        return;
    };
    if dict.get("Disabled").and_then(|v| v.as_boolean()) == Some(true) {
        return;
    }
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("launchd")
                .to_string()
        });
    let desc = format!("系统常驻服务 Launchd ({label})");

    if let Some(wd) = dict.get("WorkingDirectory").and_then(|v| v.as_string()) {
        push_reference(refs, PathBuf::from(wd), desc.clone());
    }
    if let Some(prog) = dict.get("Program").and_then(|v| v.as_string()) {
        push_reference(refs, PathBuf::from(prog), desc.clone());
    }
    collect_launchd_program_args(dict, &desc, refs);
}

/// 从常驻服务启动参数列表中提取绝对路径引用。
fn collect_launchd_program_args(
    dict: &plist::Dictionary,
    desc: &str,
    refs: &mut Vec<ActivePathReference>,
) {
    let Some(args) = dict.get("ProgramArguments").and_then(|v| v.as_array()) else {
        return;
    };
    for arg in args {
        let Some(text) = arg.as_string() else {
            continue;
        };
        for candidate in extract_paths_from_token(text) {
            push_reference(refs, candidate, desc.to_string());
        }
    }
}

/// 采集当前用户定时任务配置中引用的绝对路径。
fn collect_crontab_paths(refs: &mut Vec<ActivePathReference>) {
    let Ok(output) = Command::new("/usr/bin/crontab").arg("-l").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for token in trimmed.split_whitespace() {
            for candidate in extract_paths_from_token(token) {
                push_reference(refs, candidate, "用户 Crontab 定时任务引用".to_string());
            }
        }
    }
}

/// 从命令行片段中提取可能存在的绝对文件系统路径。
fn extract_paths_from_token(token: &str) -> Vec<PathBuf> {
    let mut results = Vec::new();
    let cleaned = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
    if cleaned.starts_with('/') {
        results.push(PathBuf::from(cleaned));
    } else if let Some((_, rhs)) = cleaned.split_once('=')
        && rhs.starts_with('/')
    {
        results.push(PathBuf::from(rhs));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证活跃保护快照能够准确保护运行中产物与常驻项目服务。
    #[test]
    fn active_guard_protects_matching_artifact_and_project_service() {
        let snapshot = ActiveUsageSnapshot::from_references(vec![
            (
                PathBuf::from("/Users/dev/Projects/api-service/.venv/bin/python3"),
                "运行中进程 python3 (PID 4242)".into(),
            ),
            (
                PathBuf::from("/Users/dev/Projects/cron-worker/run.sh"),
                "系统常驻服务 Launchd (com.dev.worker)".into(),
            ),
            (
                PathBuf::from("/Users/dev/Projects/web-docker"),
                "Docker 容器「web-prod」挂载目录".into(),
            ),
        ]);

        let hit1 = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/api-service")),
            Path::new("/Users/dev/Projects/api-service/.venv"),
        );
        assert!(hit1.is_some());
        assert!(hit1.unwrap().contains("python3"));

        let hit2 = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/cron-worker")),
            Path::new("/Users/dev/Projects/cron-worker/node_modules"),
        );
        assert!(hit2.is_some());
        assert!(hit2.unwrap().contains("Launchd"));

        let hit3 = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/web-docker")),
            Path::new("/Users/dev/Projects/web-docker/target"),
        );
        assert!(hit3.is_some());
        assert!(hit3.unwrap().contains("Docker"));

        let miss = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/old-demo")),
            Path::new("/Users/dev/Projects/old-demo/.venv"),
        );
        assert!(miss.is_none());
    }
}
