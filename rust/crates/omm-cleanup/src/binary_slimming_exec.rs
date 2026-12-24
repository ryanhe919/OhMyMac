//! 应用冗余语言包裁剪与通用二进制瘦身的安全执行器与重签校验编排实现。

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use omm_domain::{CleanupActionOutcome, CleanupActionRequest};
use omm_scanner::{
    CodeSignPosture, calculate_path_size_bytes, current_host_macho_arch,
    inspect_app_codesign_posture_async, parse_app_bundle_metadata, run_command_output_async,
};

use crate::active_guard::ActiveUsageSnapshot;
use crate::binary_slimming::check_app_running_protection;
use crate::binary_slimming_guard::{
    SlimmingBackupSession, atomic_replace_file, move_or_copy_dir, rollback_binaries,
    rollback_lprojs, validate_lproj_targets, validate_universal_targets,
};
pub use crate::binary_slimming_guard::{
    parse_lproj_resource_id, parse_thin_resource_id, validate_app_bundle_path,
};
use crate::binary_slimming_lang::detect_system_preferred_languages;

const LIPO_BIN: &str = "/usr/bin/lipo"; // macOS 通用二进制架构裁剪工具绝对路径
const CODESIGN_BIN: &str = "/usr/bin/codesign"; // macOS 代码签名与完整性校验工具绝对路径
const SLIMMING_COMMAND_TIMEOUT: Duration = Duration::from_secs(60); // 单次 lipo 或 codesign 命令超时时间

/// 描述外部 lipo 或 codesign 命令执行后的标准输出与退出结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlimmingCommandOutput {
    /// 子进程是否以成功退出码结束。
    pub success: bool,
    /// 子进程标准输出文本。
    pub stdout: String,
    /// 子进程标准错误文本。
    pub stderr: String,
}

/// 抽象 lipo 与 codesign 外部命令调用以便安全测试注入与故障模拟。
pub trait SlimmingCommandRunner: Send + Sync {
    /// 以参数数组方式异步执行目标绝对路径命令并返回输出。
    fn run<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SlimmingCommandOutput, String>> + Send + 'a>>;
}

/// 调用真实系统 /usr/bin/lipo 与 /usr/bin/codesign 的默认命令运行器。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSlimmingRunner;

impl SlimmingCommandRunner for SystemSlimmingRunner {
    /// 通过 tokio 子进程以参数数组、超时强杀和双向排空管道执行系统工具。
    fn run<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SlimmingCommandOutput, String>> + Send + 'a>> {
        Box::pin(async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = run_command_output_async(program, &refs, SLIMMING_COMMAND_TIMEOUT).await?;
            Ok(SlimmingCommandOutput {
                success: output.status.success(),
                stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            })
        })
    }
}

/// 封装瘦身执行期可注入的活跃状态、宿主机架构、首选语言与命令运行上下文。
pub struct SlimmingExecContext<'a> {
    /// 当前活跃进程保护快照。
    pub active_guard: &'a ActiveUsageSnapshot,
    /// 当前宿主机允许保留的 Mach-O 架构名。
    pub host_arch: &'a str,
    /// 系统首选语言列表。
    pub system_preferred_languages: &'a [String],
    /// 执行外部 lipo 与 codesign 命令的运行器。
    pub runner: &'a dyn SlimmingCommandRunner,
    /// 执行前强制复核目标应用代码签名分级状态的检测回调。
    pub codesign_inspector: &'a (dyn Fn(&Path) -> CodeSignPosture + Send + Sync),
}

/// 生产环境执行应用冗余语言包清理，包含完整安全复检、备份、重签名与失败回滚。
pub async fn execute_remove_app_languages(request: &CleanupActionRequest) -> CleanupActionOutcome {
    execute_remove_app_languages_for_config(request, &[]).await
}

/// 生产环境结合用户保留语言配置执行冗余语言包清理，防止过期报告误删受保留语言。
pub async fn execute_remove_app_languages_for_config(
    request: &CleanupActionRequest,
    user_preserved_languages: &[String],
) -> CleanupActionOutcome {
    let canonical_app = match validate_app_bundle_path(&request.target_path) {
        Ok(path) => path,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let active_guard = tokio::task::spawn_blocking(|| ActiveUsageSnapshot::collect(Vec::new()))
        .await
        .unwrap_or_default();
    let posture = inspect_app_codesign_posture_async(&canonical_app).await;
    let mut protected_languages = detect_system_preferred_languages();
    protected_languages.extend(user_preserved_languages.iter().cloned());
    let runner = SystemSlimmingRunner;
    let inspector = |_: &Path| posture.clone();
    let ctx = SlimmingExecContext {
        active_guard: &active_guard,
        host_arch: current_host_macho_arch(),
        system_preferred_languages: &protected_languages,
        runner: &runner,
        codesign_inspector: &inspector,
    };
    execute_remove_app_languages_with(request, &ctx).await
}

/// 使用可注入上下文执行应用冗余语言包清理、ad-hoc 重签与完整性校验。
pub async fn execute_remove_app_languages_with(
    request: &CleanupActionRequest,
    ctx: &SlimmingExecContext<'_>,
) -> CleanupActionOutcome {
    let canonical_app = match validate_slimming_target_app(&request.target_path, ctx) {
        Ok(path) => path,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let lproj_names =
        match parse_lproj_resource_id(&request.resource_id, ctx.system_preferred_languages) {
            Ok(names) => names,
            Err(message) => return failed_outcome(&request.item_id, message),
        };
    let (canon_resources, validated_lprojs) =
        match validate_lproj_targets(&canonical_app, &lproj_names) {
            Ok(targets) => targets,
            Err(message) => return failed_outcome(&request.item_id, message),
        };

    let before_resources_bytes = calculate_path_size_bytes(&canon_resources);
    let backup = match SlimmingBackupSession::create(&canonical_app) {
        Ok(session) => session,
        Err(message) => return failed_outcome(&request.item_id, message),
    };

    let lproj_backup_root = backup.backup_root.join("lproj");
    if let Err(err) = fs::create_dir_all(&lproj_backup_root) {
        backup.cleanup();
        return failed_outcome(&request.item_id, format!("无法创建语言包备份子目录：{err}"));
    }

    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(validated_lprojs.len());
    for (name, canon_lproj) in &validated_lprojs {
        let backup_dest = lproj_backup_root.join(name);
        if let Err(err) = move_or_copy_dir(canon_lproj, &backup_dest) {
            rollback_lprojs(&moved, backup, &canonical_app);
            return failed_outcome(
                &request.item_id,
                format!("移除语言包 {name} 失败，已完整回滚：{err}"),
            );
        }
        moved.push((canon_lproj.clone(), backup_dest));
    }

    if let Err(err) = resign_and_verify_app(&canonical_app, ctx.runner).await {
        rollback_lprojs(&moved, backup, &canonical_app);
        return failed_outcome(
            &request.item_id,
            format!("应用重签名或完整性校验失败，已从备份完整回滚：{err}"),
        );
    }

    let after_resources_bytes = calculate_path_size_bytes(&canon_resources);
    let reclaimed_bytes = before_resources_bytes.saturating_sub(after_resources_bytes);
    backup.cleanup();

    CleanupActionOutcome {
        item_id: request.item_id.clone(),
        succeeded: true,
        reclaimed_bytes,
        message: format!(
            "已移除 {} 个冗余语言包并通过 ad-hoc 重签名校验",
            validated_lprojs.len()
        ),
    }
}

/// 生产环境执行通用二进制架构瘦身，包含完整安全复检、备份、lipo、重签名与失败回滚。
pub async fn execute_thin_universal_binary(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let canonical_app = match validate_app_bundle_path(&request.target_path) {
        Ok(path) => path,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let active_guard = tokio::task::spawn_blocking(|| ActiveUsageSnapshot::collect(Vec::new()))
        .await
        .unwrap_or_default();
    let posture = inspect_app_codesign_posture_async(&canonical_app).await;
    let preferred = detect_system_preferred_languages();
    let runner = SystemSlimmingRunner;
    let inspector = |_: &Path| posture.clone();
    let ctx = SlimmingExecContext {
        active_guard: &active_guard,
        host_arch: current_host_macho_arch(),
        system_preferred_languages: &preferred,
        runner: &runner,
        codesign_inspector: &inspector,
    };
    execute_thin_universal_binary_with(request, &ctx).await
}

/// 使用可注入上下文执行通用二进制架构瘦身、ad-hoc 重签与完整性校验。
pub async fn execute_thin_universal_binary_with(
    request: &CleanupActionRequest,
    ctx: &SlimmingExecContext<'_>,
) -> CleanupActionOutcome {
    let canonical_app = match validate_slimming_target_app(&request.target_path, ctx) {
        Ok(path) => path,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let (target_arch, rel_paths) = match parse_thin_resource_id(&request.resource_id, ctx.host_arch)
    {
        Ok(parsed) => parsed,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let validated_bins = match validate_universal_targets(&canonical_app, &rel_paths, &target_arch)
    {
        Ok(bins) => bins,
        Err(message) => return failed_outcome(&request.item_id, message),
    };

    let before_bytes: u64 = validated_bins
        .iter()
        .fold(0u64, |acc, (_, size)| acc.saturating_add(*size));
    let backup = match SlimmingBackupSession::create(&canonical_app) {
        Ok(session) => session,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let bins_backup_root = backup.backup_root.join("bins");
    if let Err(err) = fs::create_dir_all(&bins_backup_root) {
        backup.cleanup();
        return failed_outcome(&request.item_id, format!("无法创建二进制备份子目录：{err}"));
    }

    let replaced =
        match thin_binaries_in_place(&validated_bins, &target_arch, &bins_backup_root, ctx.runner)
            .await
        {
            Ok(entries) => entries,
            Err((err, partial)) => {
                rollback_binaries(&partial, backup, &canonical_app);
                return failed_outcome(
                    &request.item_id,
                    format!("通用二进制裁剪失败，已从备份完整恢复：{err}"),
                );
            }
        };

    if let Err(err) = resign_and_verify_app(&canonical_app, ctx.runner).await {
        rollback_binaries(&replaced, backup, &canonical_app);
        return failed_outcome(
            &request.item_id,
            format!("瘦身后重签名或完整性校验失败，已从备份完整恢复：{err}"),
        );
    }

    let after_bytes: u64 = validated_bins
        .iter()
        .filter_map(|(bin, _)| fs::metadata(bin).ok().map(|m| m.len()))
        .fold(0u64, u64::saturating_add);
    let reclaimed_bytes = before_bytes.saturating_sub(after_bytes);
    backup.cleanup();

    CleanupActionOutcome {
        item_id: request.item_id.clone(),
        succeeded: true,
        reclaimed_bytes,
        message: format!(
            "已将 {} 个通用二进制瘦身为 {target_arch} 架构并通过 ad-hoc 重签名校验",
            validated_bins.len()
        ),
    }
}

/// 逐个备份并通过 lipo 裁剪通用二进制文件，失败时返回已替换列表以便原子回滚。
async fn thin_binaries_in_place(
    validated_bins: &[(PathBuf, u64)],
    target_arch: &str,
    bins_backup_root: &Path,
    runner: &dyn SlimmingCommandRunner,
) -> Result<Vec<(PathBuf, PathBuf)>, (String, Vec<(PathBuf, PathBuf)>)> {
    let mut replaced: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(validated_bins.len());
    for (idx, (canon_bin, _)) in validated_bins.iter().enumerate() {
        let orig_backup = bins_backup_root.join(format!("{idx}.orig"));
        let thin_output = bins_backup_root.join(format!("{idx}.thin"));
        let orig_perms = match fs::metadata(canon_bin).map(|m| m.permissions()) {
            Ok(perms) => perms,
            Err(err) => return Err((format!("无法读取原二进制权限：{err}"), replaced)),
        };
        if let Err(err) = fs::copy(canon_bin, &orig_backup) {
            return Err((format!("无法备份原二进制文件：{err}"), replaced));
        }
        let _ = fs::set_permissions(&orig_backup, orig_perms.clone());

        let args = vec![
            canon_bin.to_string_lossy().to_string(),
            "-thin".to_string(),
            target_arch.to_string(),
            "-output".to_string(),
            thin_output.to_string_lossy().to_string(),
        ];
        match runner.run(Path::new(LIPO_BIN), &args).await {
            Ok(out) if out.success => {}
            Ok(out) => {
                return Err((
                    format!("lipo 裁剪失败：{}", pick_command_error(&out)),
                    replaced,
                ));
            }
            Err(err) => return Err((err, replaced)),
        }

        if !thin_output.is_file() || thin_output.is_symlink() {
            return Err((
                "lipo 未生成有效的单架构二进制输出文件".to_string(),
                replaced,
            ));
        }
        let _ = fs::set_permissions(&thin_output, orig_perms);
        if let Err(err) = atomic_replace_file(&thin_output, canon_bin) {
            return Err((format!("替换瘦身后二进制文件失败：{err}"), replaced));
        }
        replaced.push((canon_bin.clone(), orig_backup));
    }
    Ok(replaced)
}

/// 对修改后的应用包依次执行 ad-hoc 重签名与严格深度签名完整性校验。
async fn resign_and_verify_app(
    canonical_app: &Path,
    runner: &dyn SlimmingCommandRunner,
) -> Result<(), String> {
    let app_arg = canonical_app.to_string_lossy().to_string();
    let sign_args = vec![
        "--force".to_string(),
        "--deep".to_string(),
        "--sign".to_string(),
        "-".to_string(),
        app_arg.clone(),
    ];
    let sign_out = runner.run(Path::new(CODESIGN_BIN), &sign_args).await?;
    if !sign_out.success {
        return Err(format!(
            "codesign 重签失败：{}",
            pick_command_error(&sign_out)
        ));
    }

    let verify_args = vec![
        "--verify".to_string(),
        "--deep".to_string(),
        "--strict".to_string(),
        app_arg,
    ];
    let verify_out = runner.run(Path::new(CODESIGN_BIN), &verify_args).await?;
    if !verify_out.success {
        return Err(format!(
            "codesign --verify 校验未通过：{}",
            pick_command_error(&verify_out)
        ));
    }
    Ok(())
}

/// 综合校验目标应用包路径安全边界、非运行态以及可重签代码签名分级。
fn validate_slimming_target_app(
    raw_target: &str,
    ctx: &SlimmingExecContext<'_>,
) -> Result<PathBuf, String> {
    let canonical_app = validate_app_bundle_path(raw_target)?;
    let meta = parse_app_bundle_metadata(&canonical_app);
    let app_name = meta.display_name.unwrap_or_else(|| {
        canonical_app
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Application")
            .to_string()
    });
    if let Some(running_reason) = check_app_running_protection(
        &canonical_app,
        meta.bundle_id.as_deref(),
        &app_name,
        ctx.active_guard,
    ) {
        return Err(format!("安全护栏拦截：{running_reason}"));
    }

    match (ctx.codesign_inspector)(&canonical_app) {
        CodeSignPosture::Resignable { .. } => Ok(canonical_app),
        CodeSignPosture::Protected { reason } => {
            Err(format!("安全护栏拦截：受保护应用禁止修改（{reason}）"))
        }
    }
}

/// 构造统一格式的失败清理动作回执。
fn failed_outcome(item_id: &str, message: String) -> CleanupActionOutcome {
    CleanupActionOutcome {
        item_id: item_id.to_string(),
        succeeded: false,
        reclaimed_bytes: 0,
        message,
    }
}

/// 从子进程输出中提取最清晰的错误诊断摘要。
fn pick_command_error(out: &SlimmingCommandOutput) -> String {
    if !out.stderr.is_empty() {
        out.stderr.clone()
    } else if !out.stdout.is_empty() {
        out.stdout.clone()
    } else {
        "外部命令返回非零退出状态".to_string()
    }
}
