//! 应用冗余语言包裁剪与通用二进制瘦身的安全执行器、异步 I/O 卸载与事务回滚编排。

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
use crate::binary_slimming_backup::{SlimmingBackupSession, atomic_replace_file};
use crate::binary_slimming_guard::{
    ValidatedLprojBatch, ValidatedUniversalBinary, validate_lproj_targets,
    validate_universal_targets,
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
    /// 通过 tokio 子进程以参数数组、超时强杀与显式 waitpid 回收执行系统工具。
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

/// 抽象应用包代码签名安全分级异步检测契约以支持真实检签与测试注入。
pub trait SlimmingCodesignInspector: Send + Sync {
    /// 对刚通过路径与 FD 核验的应用规范路径执行实时代码签名分级检测。
    fn inspect<'a>(
        &'a self,
        canonical_app: &'a Path,
    ) -> Pin<Box<dyn Future<Output = CodeSignPosture> + Send + 'a>>;
}

/// 调用真实异步 codesign 检签器实时核验应用与全部内嵌组件的默认检测实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCodesignInspector;

impl SlimmingCodesignInspector for SystemCodesignInspector {
    /// 对目标应用及其内嵌组件执行实时异步签名与 Entitlements 安全分级检测。
    fn inspect<'a>(
        &'a self,
        canonical_app: &'a Path,
    ) -> Pin<Box<dyn Future<Output = CodeSignPosture> + Send + 'a>> {
        Box::pin(inspect_app_codesign_posture_async(canonical_app))
    }
}

impl<F> SlimmingCodesignInspector for F
where
    F: Fn(&Path) -> CodeSignPosture + Send + Sync,
{
    /// 将同步测试闭包适配为异步代码签名检测器实现。
    fn inspect<'a>(
        &'a self,
        canonical_app: &'a Path,
    ) -> Pin<Box<dyn Future<Output = CodeSignPosture> + Send + 'a>> {
        let posture = self(canonical_app);
        Box::pin(async move { posture })
    }
}

/// 封装瘦身执行期可注入的活跃状态、宿主机架构、受保护语言与命令运行上下文。
pub struct SlimmingExecContext<'a> {
    /// 当前活跃进程保护快照。
    pub active_guard: &'a ActiveUsageSnapshot,
    /// 当前宿主机允许保留的 Mach-O 架构名。
    pub host_arch: &'a str,
    /// 始终不可删除的系统首选与用户配置保留语言列表。
    pub system_preferred_languages: &'a [String],
    /// 执行外部 lipo 与 codesign 命令的运行器。
    pub runner: &'a dyn SlimmingCommandRunner,
    /// 执行前强制实时复核目标应用代码签名分级状态的异步检测器。
    pub codesign_inspector: &'a dyn SlimmingCodesignInspector,
}

/// 生产环境执行应用冗余语言包清理，强制显式传入用户保留语言列表防止静默绕过。
pub async fn execute_remove_app_languages(
    request: &CleanupActionRequest,
    user_preserved_languages: &[String],
) -> CleanupActionOutcome {
    let active_guard = tokio::task::spawn_blocking(|| ActiveUsageSnapshot::collect(Vec::new()))
        .await
        .unwrap_or_default();
    let mut protected_languages = tokio::task::spawn_blocking(detect_system_preferred_languages)
        .await
        .unwrap_or_default();
    protected_languages.extend(user_preserved_languages.iter().cloned());
    let runner = SystemSlimmingRunner;
    let inspector = SystemCodesignInspector;
    let ctx = SlimmingExecContext {
        active_guard: &active_guard,
        host_arch: current_host_macho_arch(),
        system_preferred_languages: &protected_languages,
        runner: &runner,
        codesign_inspector: &inspector,
    };
    execute_remove_app_languages_with(request, &ctx).await
}

/// 使用可注入上下文执行应用冗余语言包清理、整包快照保护、重签与完整回滚。
pub async fn execute_remove_app_languages_with(
    request: &CleanupActionRequest,
    ctx: &SlimmingExecContext<'_>,
) -> CleanupActionOutcome {
    let canonical_app = match validate_slimming_target_app(&request.target_path, ctx).await {
        Ok(path) => path,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let lproj_names =
        match parse_lproj_resource_id(&request.resource_id, ctx.system_preferred_languages) {
            Ok(names) => names,
            Err(message) => return failed_outcome(&request.item_id, message),
        };
    let app_for_prep = canonical_app.clone();
    let names_for_prep = lproj_names.clone();
    let (batch, before_bytes, backup) = match tokio::task::spawn_blocking(move || {
        prepare_lproj_removal(&app_for_prep, &names_for_prep)
    })
    .await
    {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(message)) => return failed_outcome(&request.item_id, message),
        Err(err) => {
            return failed_outcome(&request.item_id, format!("准备语言包清理任务失败：{err}"));
        }
    };

    let target_count = batch.targets.len();
    let canon_resources = batch.canon_resources.clone();
    let remove_res = tokio::task::spawn_blocking(move || remove_validated_lprojs(&batch)).await;
    if let Err(err) = flatten_blocking_result(remove_res) {
        return rollback_and_fail(
            &request.item_id,
            backup,
            canonical_app,
            "移除语言包失败",
            err,
        )
        .await;
    }

    if let Err(err) = resign_and_verify_app(&canonical_app, ctx.runner).await {
        return rollback_and_fail(
            &request.item_id,
            backup,
            canonical_app,
            "应用重签名或完整性校验失败",
            err,
        )
        .await;
    }

    let reclaimed_bytes = tokio::task::spawn_blocking(move || {
        let after = calculate_path_size_bytes(&canon_resources);
        if let Err(err) = backup.cleanup() {
            tracing::warn!(error = %err, "failed to clean slimming backup dir after lproj removal");
        }
        before_bytes.saturating_sub(after)
    })
    .await
    .unwrap_or(0);

    CleanupActionOutcome {
        item_id: request.item_id.clone(),
        succeeded: true,
        reclaimed_bytes,
        message: format!("已移除 {target_count} 个冗余语言包并通过 ad-hoc 重签名校验"),
    }
}

/// 生产环境执行通用二进制架构瘦身，包含实时签检、整包快照、lipo、重签名与原子回滚。
pub async fn execute_thin_universal_binary(request: &CleanupActionRequest) -> CleanupActionOutcome {
    let active_guard = tokio::task::spawn_blocking(|| ActiveUsageSnapshot::collect(Vec::new()))
        .await
        .unwrap_or_default();
    let preferred = tokio::task::spawn_blocking(detect_system_preferred_languages)
        .await
        .unwrap_or_default();
    let runner = SystemSlimmingRunner;
    let inspector = SystemCodesignInspector;
    let ctx = SlimmingExecContext {
        active_guard: &active_guard,
        host_arch: current_host_macho_arch(),
        system_preferred_languages: &preferred,
        runner: &runner,
        codesign_inspector: &inspector,
    };
    execute_thin_universal_binary_with(request, &ctx).await
}

/// 使用可注入上下文执行通用二进制架构瘦身、整包快照保护、重签与完整回滚。
pub async fn execute_thin_universal_binary_with(
    request: &CleanupActionRequest,
    ctx: &SlimmingExecContext<'_>,
) -> CleanupActionOutcome {
    let canonical_app = match validate_slimming_target_app(&request.target_path, ctx).await {
        Ok(path) => path,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let (target_arch, rel_paths) = match parse_thin_resource_id(&request.resource_id, ctx.host_arch)
    {
        Ok(parsed) => parsed,
        Err(message) => return failed_outcome(&request.item_id, message),
    };
    let app_for_prep = canonical_app.clone();
    let rels_for_prep = rel_paths.clone();
    let arch_for_prep = target_arch.clone();
    let (validated_bins, before_bytes, backup, bins_staging) =
        match tokio::task::spawn_blocking(move || {
            prepare_binary_thinning(&app_for_prep, &rels_for_prep, &arch_for_prep)
        })
        .await
        {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(message)) => return failed_outcome(&request.item_id, message),
            Err(err) => {
                return failed_outcome(&request.item_id, format!("准备二进制瘦身任务失败：{err}"));
            }
        };

    let bin_paths: Vec<PathBuf> = validated_bins
        .iter()
        .map(|b| b.canon_path.clone())
        .collect();
    let thin_res =
        thin_binaries_in_place(&validated_bins, &target_arch, &bins_staging, ctx.runner).await;
    drop(validated_bins);
    if let Err(err) = thin_res {
        return rollback_and_fail(
            &request.item_id,
            backup,
            canonical_app,
            "通用二进制裁剪失败",
            err,
        )
        .await;
    }

    if let Err(err) = resign_and_verify_app(&canonical_app, ctx.runner).await {
        return rollback_and_fail(
            &request.item_id,
            backup,
            canonical_app,
            "瘦身后重签名或完整性校验失败",
            err,
        )
        .await;
    }

    let bin_count = bin_paths.len();
    let reclaimed_bytes = tokio::task::spawn_blocking(move || {
        let after: u64 = bin_paths
            .iter()
            .filter_map(|bin| fs::metadata(bin).ok().map(|m| m.len()))
            .fold(0u64, u64::saturating_add);
        if let Err(err) = backup.cleanup() {
            tracing::warn!(error = %err, "failed to clean slimming backup dir after binary thinning");
        }
        before_bytes.saturating_sub(after)
    })
    .await
    .unwrap_or(0);

    CleanupActionOutcome {
        item_id: request.item_id.clone(),
        succeeded: true,
        reclaimed_bytes,
        message: format!(
            "已将 {bin_count} 个通用二进制瘦身为 {target_arch} 架构并通过 ad-hoc 重签名校验"
        ),
    }
}

/// 在阻塞线程池上校验语言包目标、统计裁剪前体积并创建整座应用包快照备份。
fn prepare_lproj_removal(
    canonical_app: &Path,
    lproj_names: &[String],
) -> Result<(ValidatedLprojBatch, u64, SlimmingBackupSession), String> {
    let batch = validate_lproj_targets(canonical_app, lproj_names)?;
    let before_bytes = calculate_path_size_bytes(&batch.canon_resources);
    let backup = SlimmingBackupSession::create(canonical_app)?;
    Ok((batch, before_bytes, backup))
}

/// 在阻塞线程池上校验通用二进制目标、统计裁剪前体积并创建整座应用包快照与暂存目录。
fn prepare_binary_thinning(
    canonical_app: &Path,
    rel_paths: &[String],
    target_arch: &str,
) -> Result<
    (
        Vec<ValidatedUniversalBinary>,
        u64,
        SlimmingBackupSession,
        PathBuf,
    ),
    String,
> {
    let validated_bins = validate_universal_targets(canonical_app, rel_paths, target_arch)?;
    let before_bytes = validated_bins
        .iter()
        .fold(0u64, |acc, b| acc.saturating_add(b.original_size));
    let backup = SlimmingBackupSession::create(canonical_app)?;
    let bins_staging = backup.backup_root.join("thin_staging");
    if let Err(err) = fs::create_dir_all(&bins_staging) {
        let _ = backup.cleanup();
        return Err(format!("无法创建二进制瘦身暂存目录：{err}"));
    }
    Ok((validated_bins, before_bytes, backup, bins_staging))
}

/// 在已固定 Resources 目录复核无符号链接调包后逐项移除目标语言包目录。
fn remove_validated_lprojs(batch: &ValidatedLprojBatch) -> Result<(), String> {
    for (name, canon_lproj) in &batch.targets {
        if !batch.pinned_resources.fstatat_is_real_dir(name)? {
            return Err(format!(
                "安全护栏拦截：语言包 {name} 在删除前被替换为符号链接"
            ));
        }
        fs::remove_dir_all(canon_lproj).map_err(|err| format!("移除语言包 {name} 失败：{err}"))?;
    }
    Ok(())
}

/// 逐个通过 lipo 裁剪通用二进制并经由防符号链接临时文件原子替换原二进制。
async fn thin_binaries_in_place(
    validated_bins: &[ValidatedUniversalBinary],
    target_arch: &str,
    bins_staging: &Path,
    runner: &dyn SlimmingCommandRunner,
) -> Result<(), String> {
    for (idx, bin) in validated_bins.iter().enumerate() {
        if !bin.pinned_parent.fstatat_is_real_file(&bin.file_name)? {
            return Err(format!(
                "安全护栏拦截：目标二进制 {} 在裁剪前被替换为符号链接",
                bin.file_name
            ));
        }
        let orig_perms = fs::symlink_metadata(&bin.canon_path)
            .map(|m| m.permissions())
            .map_err(|err| format!("无法读取原二进制权限：{err}"))?;
        let thin_output = bins_staging.join(format!("{idx}.thin"));
        let args = vec![
            bin.canon_path.to_string_lossy().to_string(),
            "-thin".to_string(),
            target_arch.to_string(),
            "-output".to_string(),
            thin_output.to_string_lossy().to_string(),
        ];

        let out = runner.run(Path::new(LIPO_BIN), &args).await?;
        if !out.success {
            return Err(format!("lipo 裁剪失败：{}", pick_command_error(&out)));
        }

        let thin_meta = fs::symlink_metadata(&thin_output)
            .map_err(|_| "lipo 未生成有效的单架构二进制输出文件".to_string())?;
        if thin_meta.file_type().is_symlink() || !thin_meta.is_file() || thin_meta.len() == 0 {
            return Err("lipo 输出文件为空或为非法符号链接".to_string());
        }

        let dst_path = bin.canon_path.clone();
        let replace_res = tokio::task::spawn_blocking(move || {
            atomic_replace_file(&thin_output, &dst_path, &orig_perms)
        })
        .await;
        flatten_blocking_result(
            replace_res.map(|inner| inner.map_err(|err| format!("原子替换瘦身二进制失败：{err}"))),
        )?;
    }
    Ok(())
}

/// 在阻塞线程池上执行完整应用包回滚；回滚成功方清理备份，失败时保留备份并明确回报路径。
async fn rollback_and_fail(
    item_id: &str,
    backup: SlimmingBackupSession,
    canonical_app: PathBuf,
    stage_label: &str,
    cause: String,
) -> CleanupActionOutcome {
    let backup_dir_display = backup.backup_root.display().to_string();
    let rollback_res = tokio::task::spawn_blocking(move || {
        backup.restore_full_bundle(&canonical_app)?;
        if let Err(err) = backup.cleanup() {
            tracing::warn!(error = %err, "failed to remove slimming backup dir after successful rollback");
        }
        Ok::<(), String>(())
    })
    .await;

    match flatten_blocking_result(rollback_res) {
        Ok(()) => failed_outcome(
            item_id,
            format!("{stage_label}，已从整包备份完整回滚原应用：{cause}"),
        ),
        Err(rollback_err) => failed_outcome(
            item_id,
            format!(
                "{stage_label}（{cause}），且自动回滚未完成（{rollback_err}）；原始备份保留于 {backup_dir_display}"
            ),
        ),
    }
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

/// 综合校验目标应用包路径安全边界、非运行态以及实时可重签代码签名分级。
async fn validate_slimming_target_app(
    raw_target: &str,
    ctx: &SlimmingExecContext<'_>,
) -> Result<PathBuf, String> {
    let target_owned = raw_target.to_string();
    let canonical_app = flatten_blocking_result(
        tokio::task::spawn_blocking(move || validate_app_bundle_path(&target_owned)).await,
    )?;
    let app_for_meta = canonical_app.clone();
    let meta = tokio::task::spawn_blocking(move || parse_app_bundle_metadata(&app_for_meta))
        .await
        .map_err(|err| format!("读取应用元数据任务失败：{err}"))?;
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

    match ctx.codesign_inspector.inspect(&canonical_app).await {
        CodeSignPosture::Resignable { .. } => Ok(canonical_app),
        CodeSignPosture::Protected { reason } => {
            Err(format!("安全护栏拦截：受保护应用禁止修改（{reason}）"))
        }
    }
}

/// 展平 tokio spawn_blocking 的 JoinError 与内部业务错误结果。
fn flatten_blocking_result<T>(
    res: Result<Result<T, String>, tokio::task::JoinError>,
) -> Result<T, String> {
    match res {
        Ok(inner) => inner,
        Err(err) => Err(format!("后台文件系统任务执行异常：{err}")),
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
