use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Describes an active process, persistent macOS service, cron job, or Docker container
/// currently using or referencing a filesystem path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePathReference {
    pub path: PathBuf,
    pub canonical_path: Option<PathBuf>,
    pub source_description: String,
}

/// Point-in-time snapshot of live processes, LaunchAgents/Daemons, crontab entries,
/// and Docker container bind mounts used to protect locally deployed services and live libraries.
#[derive(Debug, Default, Clone)]
pub struct ActiveUsageSnapshot {
    references: Vec<ActivePathReference>,
}

impl ActiveUsageSnapshot {
    /// Captures live system usage across running processes, LaunchAgents/Daemons, crontab,
    /// and optional Docker container bind mounts.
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

    /// Creates a deterministic snapshot from explicit references (for unit tests).
    pub fn from_references(entries: Vec<(PathBuf, String)>) -> Self {
        let mut refs = Vec::new();
        for (path, desc) in entries {
            push_reference(&mut refs, path, desc);
        }
        Self { references: refs }
    }

    /// Checks whether either `artifact_path` or its parent `project_root` is actively used
    /// by a running process, loaded library, LaunchAgent/Daemon, cron job, or Docker bind mount.
    pub fn check_protection(
        &self,
        project_root: Option<&Path>,
        artifact_path: &Path,
    ) -> Option<String> {
        let artifact_canon = fs::canonicalize(artifact_path).ok();
        let project_canon = project_root.and_then(|p| fs::canonicalize(p).ok());

        for entry in &self.references {
            // Direct hit: an active process / library / service resides inside the artifact itself
            if path_matches_scope(
                &entry.path,
                entry.canonical_path.as_deref(),
                artifact_path,
                artifact_canon.as_deref(),
            ) {
                return Some(format!("依赖目录正在被使用：{}", entry.source_description));
            }

            // Project-level hit: a running process / Launchd service / Docker container is rooted in this project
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

    /// Checks whether a standalone directory (e.g. a ~/Library app directory) is currently used by a live process.
    pub fn is_path_in_use(&self, path: &Path) -> Option<String> {
        self.check_protection(None, path)
    }

    pub fn reference_count(&self) -> usize {
        self.references.len()
    }
}

/// Returns true if `active_path` is equal to `scope` or lives inside `scope` (e.g., `/proj/.venv/bin/python` inside `/proj/.venv`).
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

fn push_reference(refs: &mut Vec<ActivePathReference>, path: PathBuf, source_description: String) {
    if !path.is_absolute() {
        return;
    }
    // Ignore overly broad system roots that would cause false protection matches
    if path == Path::new("/")
        || path == Path::new("/Users")
        || path == Path::new("/Applications")
        || path == Path::new("/tmp")
        || path == Path::new("/private/tmp")
        || path == Path::new("/var")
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
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid) = parts.next() else {
            continue;
        };
        if pid == current_pid {
            continue;
        }
        let Some(comm) = parts.next() else {
            continue;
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
}

/// Captures current working directories (`cwd`) and memory-mapped binaries/shared libraries (`txt`)
/// of user processes via a single lightweight `lsof` pass — catches live `.venv/lib/*.so` and `node_modules/*.node`.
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
            // Skip Apple system libraries to keep snapshot compact and fast
            if name.starts_with("/System/")
                || name.starts_with("/usr/lib/")
                || name.starts_with("/usr/libexec/")
                || name.starts_with("/Library/Apple/")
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

fn collect_launchd_services(refs: &mut Vec<ActivePathReference>) {
    let mut plist_dirs = vec![
        PathBuf::from("/Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        plist_dirs.push(PathBuf::from(home).join("Library/LaunchAgents"));
    }

    for dir in plist_dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Ok(val) = plist::Value::from_file(&path) else {
                continue;
            };
            let Some(dict) = val.as_dictionary() else {
                continue;
            };
            // Skip explicitly disabled LaunchAgents
            if dict.get("Disabled").and_then(|v| v.as_boolean()) == Some(true) {
                continue;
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
            if let Some(args) = dict.get("ProgramArguments").and_then(|v| v.as_array()) {
                for arg in args {
                    if let Some(s) = arg.as_string() {
                        for candidate in extract_paths_from_token(s) {
                            push_reference(refs, candidate, desc.clone());
                        }
                    }
                }
            }
        }
    }
}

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

        // Direct venv binary hit
        let hit1 = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/api-service")),
            Path::new("/Users/dev/Projects/api-service/.venv"),
        );
        assert!(hit1.is_some());
        assert!(hit1.unwrap().contains("python3"));

        // Project-level Launchd service hit protects sibling node_modules
        let hit2 = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/cron-worker")),
            Path::new("/Users/dev/Projects/cron-worker/node_modules"),
        );
        assert!(hit2.is_some());
        assert!(hit2.unwrap().contains("Launchd"));

        // Docker bind mount protects project target
        let hit3 = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/web-docker")),
            Path::new("/Users/dev/Projects/web-docker/target"),
        );
        assert!(hit3.is_some());
        assert!(hit3.unwrap().contains("Docker"));

        // Unrelated dormant project is NOT blocked
        let miss = snapshot.check_protection(
            Some(Path::new("/Users/dev/Projects/old-demo")),
            Path::new("/Users/dev/Projects/old-demo/.venv"),
        );
        assert!(miss.is_none());
    }
}
