mod askpass;

pub use askpass::SudoAskpassCallback;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use askpass::AskpassBridge;
use omm_cleanup::DeepCleanupService;
use omm_domain::{
    AppStorageBreakdown, BrewOutdatedEntry, CleanupActionOutcome, CleanupActionRequest,
    CleanupConfig, CleanupScanReport, CoreHealthInfo, DomainError, GlobalSpaceReport,
    InstallSource, LaunchItemRecord, LaunchItemScope, MasOutdatedEntry, OperationLogEvent,
    ScanProgressEvent, SoftwareItem, SoftwareProvider,
};
use omm_providers::{AppBundleProvider, HomebrewProvider, merge_software_items};
use omm_storage::InMemorySoftwareStore;
use omm_uninstaller::UninstallerService;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Notify;

pub(crate) struct CancellationSignal {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancellationSignal {
    pub(crate) fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    pub(crate) fn trigger(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Primary facade orchestrating providers, uninstaller safety rules, deep cleanup, Brew tasks, and storage.
pub struct OhMyMacEngine {
    providers: Vec<Arc<dyn SoftwareProvider>>,
    uninstaller: UninstallerService,
    cleanup: DeepCleanupService,
    storage: InMemorySoftwareStore,
    started_at: Instant,
    cancellations: Mutex<HashMap<String, Arc<CancellationSignal>>>,
}

impl OhMyMacEngine {
    /// Creates an engine wired with default macOS providers and deep cleanup service.
    pub fn new_default() -> Self {
        let providers: Vec<Arc<dyn SoftwareProvider>> = vec![
            Arc::new(AppBundleProvider::default_macos()),
            Arc::new(HomebrewProvider::default_apple_silicon()),
        ];

        Self {
            providers,
            uninstaller: UninstallerService::default(),
            cleanup: DeepCleanupService::default(),
            storage: InMemorySoftwareStore::default(),
            started_at: Instant::now(),
            cancellations: Mutex::new(HashMap::new()),
        }
    }

    /// Creates an engine with custom providers (useful for tests and plugins).
    pub fn with_providers(providers: Vec<Arc<dyn SoftwareProvider>>) -> Self {
        Self {
            providers,
            uninstaller: UninstallerService::default(),
            cleanup: DeepCleanupService::default(),
            storage: InMemorySoftwareStore::default(),
            started_at: Instant::now(),
            cancellations: Mutex::new(HashMap::new()),
        }
    }

    pub fn health(&self) -> CoreHealthInfo {
        let engine_version = option_env!("OHMYMAC_RELEASE_VERSION")
            .filter(|v| !v.is_empty())
            .unwrap_or(env!("CARGO_PKG_VERSION"));
        CoreHealthInfo {
            engine_version: engine_version.to_string(),
            rust_target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            host_arch: std::env::consts::ARCH.to_string(),
            registered_providers: self
                .providers
                .iter()
                .map(|provider| provider.id().to_string())
                .collect(),
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }

    /// Returns whether Homebrew (`brew`) is available on this Mac.
    pub fn is_homebrew_installed(&self) -> bool {
        HomebrewProvider::find_brew_binary().is_some()
    }

    /// Returns whether Mac App Store CLI (`mas`) is available on this Mac.
    pub fn is_mas_installed(&self) -> bool {
        HomebrewProvider::find_mas_binary().is_some()
    }

    pub fn cached_software(&self) -> Vec<SoftwareItem> {
        self.storage.list_all()
    }

    pub fn validate_removable_path(&self, path: &Path) -> Result<(), DomainError> {
        self.uninstaller.validate_path(path)
    }

    /// Runs all registered software providers asynchronously while streaming progress,
    /// and merges Homebrew Casks with their corresponding `.app` bundles.
    pub async fn scan_all<F>(&self, on_progress: F) -> Result<Vec<SoftwareItem>, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let total_steps = self.providers.len() as u32;
        let mut all_items = Vec::new();

        on_progress(ScanProgressEvent {
            stage: "starting".to_string(),
            message: format!("开始扫描，共 {} 个软件源...", total_steps),
            completed_steps: 0,
            total_steps,
            discovered_count: 0,
        });

        for (index, provider) in self.providers.iter().enumerate() {
            let step = (index + 1) as u32;
            on_progress(ScanProgressEvent {
                stage: provider.id().to_string(),
                message: format!("正在扫描 {}...", provider.display_name()),
                completed_steps: index as u32,
                total_steps,
                discovered_count: all_items.len() as u32,
            });

            let mut discovered = provider.scan().await?;
            all_items.append(&mut discovered);

            on_progress(ScanProgressEvent {
                stage: provider.id().to_string(),
                message: format!("已完成 {} 扫描", provider.display_name()),
                completed_steps: step,
                total_steps,
                discovered_count: all_items.len() as u32,
            });
        }

        let mut merged = merge_software_items(all_items);
        // Enrich Mac App Store apps with exact numeric track IDs when `mas` CLI is installed.
        if HomebrewProvider::find_mas_binary().is_some()
            && let Ok(mas_map) =
                tokio::task::spawn_blocking(HomebrewProvider::list_mas_installed_map).await
            && !mas_map.is_empty()
        {
            for item in &mut merged {
                if item.source == InstallSource::AppStore && item.mas_app_id.is_none() {
                    if let Some(&id) = mas_map.get(&item.name.to_ascii_lowercase()) {
                        item.mas_app_id = Some(id);
                    } else if let Some(stem) = Path::new(&item.install_path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::to_ascii_lowercase)
                        && let Some(&id) = mas_map.get(&stem)
                    {
                        item.mas_app_id = Some(id);
                    }
                }
            }
        }
        merged.sort_by_key(|a| a.name.to_lowercase());
        self.storage.replace_all(merged.clone());

        on_progress(ScanProgressEvent {
            stage: "completed".to_string(),
            message: format!("扫描完成，共发现 {} 项软件", merged.len()),
            completed_steps: total_steps,
            total_steps,
            discovered_count: merged.len() as u32,
        });

        Ok(merged)
    }

    /// Deeply inspects all associated directories, caches, preferences, containers, and zap items
    /// for a cached software item, excluding paths owned by more specific sibling Bundle IDs.
    pub async fn inspect_app_storage(
        &self,
        app_id: &str,
    ) -> Result<AppStorageBreakdown, DomainError> {
        let items = self.storage.list_all();
        let target = items
            .iter()
            .find(|i| i.id == app_id)
            .cloned()
            .ok_or_else(|| {
                DomainError::InvalidArgument(format!("unknown software id: {app_id}"))
            })?;

        let breakdown = tokio::task::spawn_blocking(move || {
            let svc = UninstallerService::default();
            svc.inspect_app_storage_with_peers(&target, &items)
        })
        .await
        .map_err(|e| DomainError::ProviderFailure {
            provider: "uninstaller".to_string(),
            message: e.to_string(),
        })?;

        Ok(breakdown)
    }

    /// Discovers macOS `LaunchAgents`, `LaunchDaemons`, and embedded `LoginItems` belonging to an app.
    pub async fn inspect_app_launch_items(
        &self,
        app_id: &str,
    ) -> Result<Vec<LaunchItemRecord>, DomainError> {
        let items = self.storage.list_all();
        let target = items.into_iter().find(|i| i.id == app_id).ok_or_else(|| {
            DomainError::InvalidArgument(format!("unknown software id: {app_id}"))
        })?;

        let records = tokio::task::spawn_blocking(move || {
            let svc = UninstallerService::default();
            svc.inspect_app_launch_items(&target)
        })
        .await
        .map_err(|e| DomainError::ProviderFailure {
            provider: "uninstaller".to_string(),
            message: e.to_string(),
        })?;

        Ok(records)
    }

    /// Enables or disables a macOS `LaunchAgent` / `LaunchDaemon` via `launchctl`.
    /// User agents execute without root; global agents/daemons use `sudo -A /bin/launchctl` via `AskpassBridge`.
    #[allow(clippy::too_many_arguments)]
    pub async fn set_launch_item_enabled_with_askpass<F>(
        &self,
        operation_id: String,
        label: String,
        plist_path: PathBuf,
        scope: LaunchItemScope,
        enabled: bool,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        if !is_valid_launch_label(&label) {
            return Err(DomainError::InvalidArgument(format!(
                "无效的 LaunchAgent Label: {label}"
            )));
        }
        if scope == LaunchItemScope::LoginItem {
            return Err(DomainError::InvalidArgument(
                "应用内嵌 LoginItem 请在「系统设置 › 通用 › 登录项与扩展」中管理".to_string(),
            ));
        }
        if !plist_path.is_file() || plist_path.extension().and_then(|s| s.to_str()) != Some("plist")
        {
            return Err(DomainError::InvalidArgument(format!(
                "无效的 plist 文件路径: {}",
                plist_path.display()
            )));
        }

        let needs_sudo = matches!(
            scope,
            LaunchItemScope::GlobalAgent | LaunchItemScope::GlobalDaemon
        );
        let domain = if scope == LaunchItemScope::GlobalDaemon {
            "system".to_string()
        } else {
            let uid = unsafe { libc::getuid() };
            format!("gui/{uid}")
        };
        let service_target = format!("{domain}/{label}");
        let plist_str = plist_path.to_string_lossy().to_string();

        let on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync> = Arc::new(on_log);
        let cancel_signal = Arc::new(CancellationSignal::new());
        let askpass_bridge = if needs_sudo {
            match askpass {
                Some(handler) => Some(AskpassBridge::start(
                    operation_id.clone(),
                    handler,
                    Arc::clone(&on_log),
                    Arc::clone(&cancel_signal),
                )?),
                None => {
                    return Err(DomainError::ProviderFailure {
                        provider: "launchctl".to_string(),
                        message: "修改系统级后台服务需要管理员授权".to_string(),
                    });
                }
            }
        } else {
            None
        };

        // Two-step launchctl sequence:
        // - Disable: `disable <domain>/<label>` + best-effort `bootout <domain> <plist>`
        // - Enable:  `enable <domain>/<label>` + best-effort `bootstrap <domain> <plist>`
        let steps: Vec<Vec<String>> = if enabled {
            vec![
                vec!["enable".into(), service_target.clone()],
                vec!["bootstrap".into(), domain.clone(), plist_str.clone()],
            ]
        } else {
            vec![
                vec!["disable".into(), service_target.clone()],
                vec!["bootout".into(), domain.clone(), plist_str.clone()],
            ]
        };

        let mut primary_ok = true;
        for (idx, step_args) in steps.iter().enumerate() {
            let display_cmd = if needs_sudo {
                format!("$ sudo -A /bin/launchctl {}", step_args.join(" "))
            } else {
                format!("$ /bin/launchctl {}", step_args.join(" "))
            };
            on_log(OperationLogEvent {
                operation_id: operation_id.clone(),
                stream: "status".to_string(),
                line: display_cmd,
                progress: Some(if idx == 0 { 0.4 } else { 0.8 }),
                is_finished: false,
                succeeded: None,
            });

            let mut cmd = if needs_sudo {
                let mut c = Command::new("/usr/bin/sudo");
                c.arg("-A").arg("/bin/launchctl").args(step_args);
                if let Some(ref bridge) = askpass_bridge {
                    c.env("SUDO_ASKPASS", bridge.script_path());
                }
                c
            } else {
                let mut c = Command::new("/bin/launchctl");
                c.args(step_args);
                c
            };
            cmd.kill_on_drop(true);

            let out = tokio::time::timeout(Duration::from_secs(30), cmd.output())
                .await
                .map_err(|_| DomainError::ProviderFailure {
                    provider: "launchctl".to_string(),
                    message: "launchctl 执行超时".to_string(),
                })?
                .map_err(|e| DomainError::ProviderFailure {
                    provider: "launchctl".to_string(),
                    message: format!("无法启动 launchctl: {e}"),
                })?;

            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !stderr.is_empty() {
                on_log(OperationLogEvent {
                    operation_id: operation_id.clone(),
                    stream: "stderr".to_string(),
                    line: stderr,
                    progress: None,
                    is_finished: false,
                    succeeded: None,
                });
            }
            // Step 0 (`enable`/`disable`) must succeed; step 1 (`bootout`/`bootstrap`) may return
            // non-zero if already unloaded/loaded, which is harmless.
            if idx == 0 && !out.status.success() {
                primary_ok = false;
                break;
            }
        }

        drop(askpass_bridge);
        on_log(OperationLogEvent {
            operation_id,
            stream: "status".to_string(),
            line: if primary_ok {
                if enabled {
                    format!("已启用后台服务 {label}")
                } else {
                    format!("已禁用并停止后台服务 {label}")
                }
            } else {
                format!("修改后台服务 {label} 状态失败")
            },
            progress: Some(if primary_ok { 1.0 } else { 0.0 }),
            is_finished: true,
            succeeded: Some(primary_ok),
        });
        Ok(primary_ok)
    }

    /// Resets a specific macOS TCC privacy permission for an application via Apple's `tccutil reset`.
    pub async fn reset_app_tcc_permission(
        &self,
        service: &str,
        bundle_id: &str,
    ) -> Result<(), DomainError> {
        let allowed_services = [
            "All",
            "Accessibility",
            "AddressBook",
            "AppleEvents",
            "Calendar",
            "Camera",
            "ListenEvent",
            "Location",
            "MediaLibrary",
            "Microphone",
            "Photos",
            "PostEvent",
            "Reminders",
            "ScreenCapture",
            "SystemPolicyAllFiles",
            "SystemPolicyDesktopFolder",
            "SystemPolicyDocumentsFolder",
            "SystemPolicyDownloadsFolder",
            "SystemPolicyNetworkVolumes",
            "SystemPolicyRemovableVolumes",
        ];
        if !allowed_services.contains(&service) {
            return Err(DomainError::InvalidArgument(format!(
                "不支持重置该 TCC 权限项: {service}"
            )));
        }
        if !is_valid_bundle_id(bundle_id) {
            return Err(DomainError::InvalidArgument(format!(
                "无效的 Bundle ID: {bundle_id}"
            )));
        }
        let mut cmd = Command::new("/usr/bin/tccutil");
        cmd.args(["reset", service, bundle_id]).kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(15), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "tccutil".to_string(),
                message: "tccutil 执行超时".to_string(),
            })?
            .map_err(|e| DomainError::ProviderFailure {
                provider: "tccutil".to_string(),
                message: format!("无法运行 tccutil: {e}"),
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(DomainError::ProviderFailure {
                provider: "tccutil".to_string(),
                message: format!("tccutil reset 失败: {}", stderr.trim()),
            });
        }
        Ok(())
    }

    /// Flushes `cfprefsd` cached UserDefaults for `bundle_id` (`defaults delete <bundle_id>`) during App Reset.
    pub async fn clear_app_defaults_cache(&self, bundle_id: &str) -> Result<(), DomainError> {
        if !is_valid_bundle_id(bundle_id) {
            return Err(DomainError::InvalidArgument(format!(
                "无效的 Bundle ID: {bundle_id}"
            )));
        }
        let mut cmd = Command::new("/usr/bin/defaults");
        cmd.args(["delete", bundle_id]).kill_on_drop(true);
        let _ = tokio::time::timeout(Duration::from_secs(10), cmd.output()).await;
        Ok(())
    }

    /// Scans global reclaimable caches, ShipIt/Brew caches, and orphan leftovers across the Mac.
    pub async fn scan_global_space(&self) -> Result<GlobalSpaceReport, DomainError> {
        let mut installed = self.storage.list_all();
        if installed.is_empty() {
            installed = self.scan_all(|_| {}).await?;
        }
        let report = tokio::task::spawn_blocking(move || {
            let svc = UninstallerService::default();
            svc.scan_global_space(&installed)
        })
        .await
        .map_err(|e| DomainError::ProviderFailure {
            provider: "uninstaller".to_string(),
            message: e.to_string(),
        })?;

        Ok(report)
    }

    /// Runs `brew outdated --json=v2 [--greedy]` asynchronously and cross-references
    /// `installed_on_request` from cached Cellar/Caskroom receipts.
    pub async fn check_brew_outdated(
        &self,
        greedy: bool,
    ) -> Result<Vec<BrewOutdatedEntry>, DomainError> {
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Ok(Vec::new());
        };

        let mut cmd = Command::new(&brew_bin);
        cmd.arg("outdated").arg("--json=v2").kill_on_drop(true);
        if greedy {
            cmd.arg("--greedy");
        }
        apply_homebrew_env(&mut cmd);

        let output = tokio::time::timeout(Duration::from_secs(60), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "brew outdated 执行超时（60s），请检查网络或代理状态".to_string(),
            })?
            .map_err(|err| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("failed to execute brew outdated: {err}"),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!(
                    "brew outdated exited with {}: {}",
                    output.status,
                    stderr.trim()
                ),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Strip any leading Homebrew banner lines before `{`.
        let json_slice = stdout
            .find('{')
            .map(|idx| &stdout[idx..])
            .unwrap_or(stdout.as_ref());

        let parsed: Value =
            serde_json::from_str(json_slice).map_err(|err| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("failed to parse brew outdated JSON: {err}"),
            })?;

        let requested_formulae: HashSet<String> = self
            .storage
            .list_all()
            .into_iter()
            .filter(|i| {
                i.source == InstallSource::HomebrewFormula && i.installed_on_request == Some(true)
            })
            .filter_map(|i| i.brew_token)
            .collect();

        let mut results = Vec::new();

        if let Some(formulae) = parsed.get("formulae").and_then(|v| v.as_array()) {
            for f in formulae {
                let Some(token) = f.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let installed_versions = f
                    .get("installed_versions")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let current_version = f
                    .get("current_version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let pinned = f.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
                let on_req = requested_formulae.is_empty() || requested_formulae.contains(token);

                results.push(BrewOutdatedEntry {
                    token: token.to_string(),
                    is_cask: false,
                    installed_versions,
                    current_version,
                    pinned,
                    installed_on_request: on_req,
                });
            }
        }

        if let Some(casks) = parsed.get("casks").and_then(|v| v.as_array()) {
            for c in casks {
                let Some(token) = c.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let installed_versions = c
                    .get("installed_versions")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let current_version = c
                    .get("current_version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let pinned = c.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);

                results.push(BrewOutdatedEntry {
                    token: token.to_string(),
                    is_cask: true,
                    installed_versions,
                    current_version,
                    pinned,
                    installed_on_request: true,
                });
            }
        }

        Ok(results)
    }

    /// Cancels an active streaming Homebrew operation by ID.
    pub fn cancel_operation(&self, operation_id: &str) -> bool {
        if let Ok(map) = self.cancellations.lock()
            && let Some(signal) = map.get(operation_id)
        {
            signal.trigger();
            return true;
        }
        false
    }

    /// Executes `brew upgrade [--cask] <tokens...>` asynchronously without interactive sudo askpass.
    pub async fn run_brew_upgrade<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        self.run_brew_upgrade_with_askpass(operation_id, tokens, is_cask, on_log, None)
            .await
    }

    /// Executes `brew upgrade [--cask] <tokens...>` asynchronously, streaming stdout/stderr lines,
    /// live `.incomplete` download telemetry, process-group cancellation, and an optional
    /// ephemeral `SUDO_ASKPASS` bridge for `.pkg` / installer Casks that require administrator privileges.
    pub async fn run_brew_upgrade_with_askpass<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "未检测到 Homebrew 可执行文件".to_string(),
            });
        };
        let cache_dir = resolve_homebrew_cache_dir();
        self.run_brew_command_with_config(
            operation_id,
            BrewCommandMode::Upgrade { is_cask },
            tokens,
            &brew_bin,
            cache_dir,
            Duration::from_millis(1200),
            askpass,
            on_log,
        )
        .await
    }

    /// Route A: Adopts (and optionally upgrades via `--force`) an independently installed `.app`
    /// into Homebrew Cask management:
    /// - `force_overwrite = false`: `brew install --cask --adopt [--appdir=<dir>] <token>` (non-destructive)
    /// - `force_overwrite = true`:  `brew install --cask --force [--appdir=<dir>] <token>` (confirmed overwrite)
    pub async fn run_brew_adopt_cask_with_askpass<F>(
        &self,
        operation_id: String,
        token: String,
        appdir: Option<PathBuf>,
        force_overwrite: bool,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "未检测到 Homebrew 可执行文件".to_string(),
            });
        };
        if let Some(ref dir) = appdir {
            validate_brew_appdir(dir)?;
        }
        let cache_dir = resolve_homebrew_cache_dir();
        self.run_brew_command_with_config(
            operation_id,
            BrewCommandMode::AdoptCask {
                appdir,
                force_overwrite,
            },
            vec![token],
            &brew_bin,
            cache_dir,
            Duration::from_millis(1200),
            askpass,
            on_log,
        )
        .await
    }

    /// Installs a Homebrew Formula or Cask (`brew install [--cask] [--appdir=...] <token>`),
    /// used for Manifest Restore and optional `mas` CLI setup.
    pub async fn run_brew_install_with_askpass<F>(
        &self,
        operation_id: String,
        token: String,
        is_cask: bool,
        appdir: Option<PathBuf>,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "未检测到 Homebrew 可执行文件".to_string(),
            });
        };
        if let Some(ref dir) = appdir {
            validate_brew_appdir(dir)?;
        }
        let cache_dir = resolve_homebrew_cache_dir();
        self.run_brew_command_with_config(
            operation_id,
            BrewCommandMode::Install { is_cask, appdir },
            vec![token],
            &brew_bin,
            cache_dir,
            Duration::from_millis(1200),
            askpass,
            on_log,
        )
        .await
    }

    /// Pins or unpins a Homebrew Formula or Cask (`brew pin|unpin [--formula|--cask] <token>`).
    pub async fn run_brew_pin(
        &self,
        token: &str,
        is_cask: bool,
        pin: bool,
    ) -> Result<(), DomainError> {
        if !is_valid_brew_token(token) {
            return Err(DomainError::InvalidArgument(format!(
                "invalid brew token: {token}"
            )));
        }
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "未检测到 Homebrew 可执行文件".to_string(),
            });
        };
        let mut cmd = Command::new(&brew_bin);
        cmd.arg(if pin { "pin" } else { "unpin" })
            .arg(if is_cask { "--cask" } else { "--formula" })
            .arg(token)
            .kill_on_drop(true);
        apply_homebrew_env(&mut cmd);

        let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "brew pin/unpin 执行超时".to_string(),
            })?
            .map_err(|e| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("无法运行 brew pin/unpin: {e}"),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!(
                    "brew {} 失败: {}",
                    if pin { "pin" } else { "unpin" },
                    stderr.trim()
                ),
            });
        }
        Ok(())
    }

    /// Cleans download caches & old versions ONLY for the specified upgraded Homebrew tokens
    /// (`brew cleanup -s <tokens...>`).
    pub async fn run_brew_cleanup_tokens<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        if tokens.is_empty() {
            return Ok(true);
        }
        for token in &tokens {
            if !is_valid_brew_token(token) {
                return Err(DomainError::InvalidArgument(format!(
                    "invalid brew token: {token}"
                )));
            }
        }
        let Some(brew_bin) = HomebrewProvider::find_brew_binary() else {
            return Ok(false);
        };
        let mut args = vec!["cleanup".to_string(), "-s".to_string()];
        args.extend(tokens.iter().cloned());

        on_log(OperationLogEvent {
            operation_id: operation_id.clone(),
            stream: "status".to_string(),
            line: format!("$ brew {}", args.join(" ")),
            progress: Some(0.96),
            is_finished: false,
            succeeded: None,
        });

        let mut cmd = Command::new(&brew_bin);
        cmd.args(&args).kill_on_drop(true);
        apply_homebrew_env(&mut cmd);

        let output = tokio::time::timeout(Duration::from_secs(60), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: "brew cleanup 执行超时".to_string(),
            })?
            .map_err(|e| DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("无法执行 brew cleanup: {e}"),
            })?;

        let ok = output.status.success();
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().take(20) {
            if !line.trim().is_empty() {
                on_log(OperationLogEvent {
                    operation_id: operation_id.clone(),
                    stream: "stdout".to_string(),
                    line: line.to_string(),
                    progress: None,
                    is_finished: false,
                    succeeded: None,
                });
            }
        }
        on_log(OperationLogEvent {
            operation_id,
            stream: "status".to_string(),
            line: if ok {
                "已自动清理本次更新产生的 Homebrew 安装包缓存".to_string()
            } else {
                "自动清理本次 Homebrew 缓存未完全完成（不影响更新结果）".to_string()
            },
            progress: Some(1.0),
            is_finished: true,
            succeeded: Some(ok),
        });
        Ok(ok)
    }

    /// Queries `mas outdated` when Mac App Store CLI (`mas`) is installed.
    pub async fn check_mas_outdated(&self) -> Result<Vec<MasOutdatedEntry>, DomainError> {
        let Some(mas_bin) = HomebrewProvider::find_mas_binary() else {
            return Ok(Vec::new());
        };
        let mut cmd = Command::new(mas_bin);
        cmd.arg("outdated").kill_on_drop(true);
        apply_homebrew_env(&mut cmd);

        let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .map_err(|_| DomainError::ProviderFailure {
                provider: "mas".to_string(),
                message: "mas outdated 执行超时".to_string(),
            })?
            .map_err(|e| DomainError::ProviderFailure {
                provider: "mas".to_string(),
                message: format!("无法运行 mas outdated: {e}"),
            })?;

        if !output.status.success() {
            return Ok(Vec::new());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_mas_outdated_output(&stdout))
    }

    /// Runs `mas upgrade <app_ids...>` or `mas install <app_id>` with streaming logs & cancellation.
    pub async fn run_mas_command<F>(
        &self,
        operation_id: String,
        subcommand: &str,
        app_ids: Vec<u64>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        if app_ids.is_empty() || (subcommand != "upgrade" && subcommand != "install") {
            return Err(DomainError::InvalidArgument(
                "invalid mas command or empty app_ids".to_string(),
            ));
        }
        let Some(mas_bin) = HomebrewProvider::find_mas_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "mas".to_string(),
                message: "本机未安装 mas CLI（可执行 brew install mas 安装）".to_string(),
            });
        };

        let on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync> = Arc::new(on_log);
        let cancel_signal = Arc::new(CancellationSignal::new());
        if let Ok(mut map) = self.cancellations.lock() {
            map.insert(operation_id.clone(), Arc::clone(&cancel_signal));
        }

        let id_args: Vec<String> = app_ids.iter().map(|id| id.to_string()).collect();
        on_log(OperationLogEvent {
            operation_id: operation_id.clone(),
            stream: "status".to_string(),
            line: format!("$ mas {subcommand} {}", id_args.join(" ")),
            progress: Some(0.10),
            is_finished: false,
            succeeded: None,
        });

        let mut cmd = Command::new(mas_bin);
        cmd.arg(subcommand)
            .args(&id_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        apply_homebrew_env(&mut cmd);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| {
            self.cleanup_cancellation(&operation_id);
            DomainError::ProviderFailure {
                provider: "mas".to_string(),
                message: format!("无法启动 mas {subcommand}: {err}"),
            }
        })?;

        let child_pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let op_out = operation_id.clone();
        let cb_out = Arc::clone(&on_log);
        let out_task = tokio::spawn(async move {
            if let Some(pipe) = stdout {
                let mut reader = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let progress = if line.contains("Installed") || line.contains("Upgraded") {
                        Some(0.92)
                    } else if line.contains("Installing") {
                        Some(0.70)
                    } else if line.contains("Downloading") {
                        Some(0.35)
                    } else {
                        None
                    };
                    cb_out(OperationLogEvent {
                        operation_id: op_out.clone(),
                        stream: "stdout".to_string(),
                        line,
                        progress,
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        let op_err = operation_id.clone();
        let cb_err = Arc::clone(&on_log);
        let err_task = tokio::spawn(async move {
            if let Some(pipe) = stderr {
                let mut reader = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    cb_err(OperationLogEvent {
                        operation_id: op_err.clone(),
                        stream: "stderr".to_string(),
                        line,
                        progress: None,
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        let outcome = tokio::select! {
            status = child.wait() => {
                let ok = status.map(|s| s.success()).unwrap_or(false);
                (ok, false)
            }
            _ = cancel_signal.cancelled() => {
                let _ = terminate_process_group(&mut child, child_pid).await;
                (false, true)
            }
        };

        let (succeeded, cancelled) = outcome;
        if cancelled {
            out_task.abort();
            err_task.abort();
        } else {
            let _ = out_task.await;
            let _ = err_task.await;
        }
        self.cleanup_cancellation(&operation_id);

        on_log(OperationLogEvent {
            operation_id,
            stream: "status".to_string(),
            line: if cancelled {
                "App Store 更新已由用户取消".to_string()
            } else if succeeded {
                "App Store 软件更新完成".to_string()
            } else {
                "App Store 软件更新失败，请确认已在 App Store 登录或查看上方日志".to_string()
            },
            progress: Some(if succeeded { 1.0 } else { 0.0 }),
            is_finished: true,
            succeeded: Some(succeeded),
        });

        Ok(succeeded)
    }

    /// Route B helper: Installs a verified `.pkg` / `.mpkg` installer using `sudo -A /usr/sbin/installer`
    /// backed by the same ephemeral `0700` Unix-socket `SUDO_ASKPASS` bridge and process-group cancellation.
    pub async fn run_pkg_installer_with_askpass<F>(
        &self,
        operation_id: String,
        pkg_path: PathBuf,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let ext = pkg_path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !pkg_path.is_file() || (ext != "pkg" && ext != "mpkg") {
            return Err(DomainError::InvalidArgument(format!(
                "无效的安装包路径：{}",
                pkg_path.display()
            )));
        }

        let on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync> = Arc::new(on_log);
        let cancel_signal = Arc::new(CancellationSignal::new());
        if let Ok(mut map) = self.cancellations.lock() {
            map.insert(operation_id.clone(), Arc::clone(&cancel_signal));
        }

        let askpass_bridge = match askpass {
            Some(handler) => Some(
                AskpassBridge::start(
                    operation_id.clone(),
                    handler,
                    Arc::clone(&on_log),
                    Arc::clone(&cancel_signal),
                )
                .inspect_err(|_| {
                    self.cleanup_cancellation(&operation_id);
                })?,
            ),
            None => None,
        };

        let pkg_str = pkg_path.to_string_lossy().to_string();
        on_log(OperationLogEvent {
            operation_id: operation_id.clone(),
            stream: "status".to_string(),
            line: format!(
                "$ sudo -A /usr/sbin/installer -verboseR -pkg '{}' -target /",
                pkg_str
            ),
            progress: Some(0.68),
            is_finished: false,
            succeeded: None,
        });

        let mut cmd = Command::new("/usr/bin/sudo");
        cmd.arg("-A")
            .arg("/usr/sbin/installer")
            .arg("-verboseR")
            .arg("-pkg")
            .arg(&pkg_path)
            .arg("-target")
            .arg("/")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(ref bridge) = askpass_bridge {
            cmd.env("SUDO_ASKPASS", bridge.script_path());
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| {
            self.cleanup_cancellation(&operation_id);
            DomainError::ProviderFailure {
                provider: "installer".to_string(),
                message: format!("无法启动系统安装器: {err}"),
            }
        })?;

        let child_pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let op_out = operation_id.clone();
        let cb_out = Arc::clone(&on_log);
        let out_task = tokio::spawn(async move {
            if let Some(pipe) = stdout {
                let mut reader = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let progress = parse_installer_progress(&line);
                    cb_out(OperationLogEvent {
                        operation_id: op_out.clone(),
                        stream: "stdout".to_string(),
                        line,
                        progress,
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        let op_err = operation_id.clone();
        let cb_err = Arc::clone(&on_log);
        let err_task = tokio::spawn(async move {
            if let Some(pipe) = stderr {
                let mut reader = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let progress = parse_installer_progress(&line);
                    cb_err(OperationLogEvent {
                        operation_id: op_err.clone(),
                        stream: "stderr".to_string(),
                        line,
                        progress,
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        let outcome = tokio::select! {
            status = child.wait() => {
                let ok = status.map(|s| s.success()).unwrap_or(false);
                (ok, false, false)
            }
            _ = cancel_signal.cancelled() => {
                let killed = terminate_process_group(&mut child, child_pid).await;
                (false, true, !killed)
            }
        };

        let (succeeded, cancelled, root_kill_denied) = outcome;
        if cancelled {
            out_task.abort();
            err_task.abort();
        } else {
            let _ = out_task.await;
            let _ = err_task.await;
        }
        drop(askpass_bridge);
        self.cleanup_cancellation(&operation_id);

        let final_line = if cancelled && root_kill_denied {
            "系统安装器已进入特权安装阶段（无法从普通用户强行中止），请在完成或退出后刷新检查版本"
                .to_string()
        } else if cancelled {
            "安装已由用户取消".to_string()
        } else if succeeded {
            "系统安装包更新完成".to_string()
        } else {
            "系统安装包更新失败，请查看上方日志".to_string()
        };

        on_log(OperationLogEvent {
            operation_id,
            stream: "status".to_string(),
            line: final_line,
            progress: Some(if succeeded { 1.0 } else { 0.0 }),
            is_finished: true,
            succeeded: Some(succeeded),
        });

        Ok(succeeded)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn run_brew_upgrade_with_config<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        brew_bin: &Path,
        cache_dir: Option<PathBuf>,
        monitor_interval: Duration,
        askpass: Option<SudoAskpassCallback>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        self.run_brew_command_with_config(
            operation_id,
            BrewCommandMode::Upgrade { is_cask },
            tokens,
            brew_bin,
            cache_dir,
            monitor_interval,
            askpass,
            on_log,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_brew_command_with_config<F>(
        &self,
        operation_id: String,
        mode: BrewCommandMode,
        tokens: Vec<String>,
        brew_bin: &Path,
        cache_dir: Option<PathBuf>,
        monitor_interval: Duration,
        askpass: Option<SudoAskpassCallback>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        if tokens.is_empty() {
            return Err(DomainError::InvalidArgument(
                "at least one brew token is required".to_string(),
            ));
        }
        for token in &tokens {
            if !is_valid_brew_token(token) {
                return Err(DomainError::InvalidArgument(format!(
                    "invalid brew token: {token}"
                )));
            }
        }

        let on_log: Arc<dyn Fn(OperationLogEvent) + Send + Sync> = Arc::new(on_log);
        let cancel_signal = Arc::new(CancellationSignal::new());
        if let Ok(mut map) = self.cancellations.lock() {
            map.insert(operation_id.clone(), Arc::clone(&cancel_signal));
        }

        let askpass_bridge = match askpass {
            Some(handler) => Some(
                AskpassBridge::start(
                    operation_id.clone(),
                    handler,
                    Arc::clone(&on_log),
                    Arc::clone(&cancel_signal),
                )
                .inspect_err(|_| {
                    self.cleanup_cancellation(&operation_id);
                })?,
            ),
            None => None,
        };

        let is_adopt = matches!(mode, BrewCommandMode::AdoptCask { .. });
        let is_install = matches!(mode, BrewCommandMode::Install { .. });
        let mut args = match mode {
            BrewCommandMode::Upgrade { is_cask } => {
                let mut v = vec!["upgrade".to_string()];
                if is_cask {
                    v.push("--cask".to_string());
                }
                v
            }
            BrewCommandMode::AdoptCask {
                appdir,
                force_overwrite,
            } => {
                let mut v = vec![
                    "install".to_string(),
                    "--cask".to_string(),
                    if force_overwrite {
                        "--force".to_string()
                    } else {
                        "--adopt".to_string()
                    },
                ];
                if let Some(dir) = appdir {
                    let normalized = dir.to_string_lossy();
                    let trimmed = normalized.trim_end_matches('/');
                    if !trimmed.is_empty() && trimmed != "/Applications" && dir.is_absolute() {
                        v.push(format!("--appdir={trimmed}"));
                    }
                }
                v
            }
            BrewCommandMode::Install { is_cask, appdir } => {
                let mut v = vec!["install".to_string()];
                if is_cask {
                    v.push("--cask".to_string());
                    if let Some(dir) = appdir {
                        let normalized = dir.to_string_lossy();
                        let trimmed = normalized.trim_end_matches('/');
                        if !trimmed.is_empty() && trimmed != "/Applications" && dir.is_absolute() {
                            v.push(format!("--appdir={trimmed}"));
                        }
                    }
                }
                v
            }
        };
        args.extend(tokens.iter().cloned());

        on_log(OperationLogEvent {
            operation_id: operation_id.clone(),
            stream: "status".to_string(),
            line: format!("$ brew {}", args.join(" ")),
            progress: Some(0.05),
            is_finished: false,
            succeeded: None,
        });

        let mut cmd = Command::new(brew_bin);
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        apply_homebrew_env(&mut cmd);
        if let Some(ref dir) = cache_dir {
            cmd.env("HOMEBREW_CACHE", dir);
        }
        if let Some(ref bridge) = askpass_bridge {
            cmd.env("SUDO_ASKPASS", bridge.script_path());
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| {
            self.cleanup_cancellation(&operation_id);
            DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("无法启动 brew upgrade: {err}"),
            }
        })?;

        let child_pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let tracker = Arc::new(Mutex::new(BrewProgressTracker::new(tokens.len())));

        let op_out = operation_id.clone();
        let cb_out = Arc::clone(&on_log);
        let tracker_out = Arc::clone(&tracker);
        let out_task = tokio::spawn(async move {
            if let Some(pipe) = stdout {
                let mut reader = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let progress = tracker_out.lock().ok().and_then(|mut t| t.on_line(&line));
                    cb_out(OperationLogEvent {
                        operation_id: op_out.clone(),
                        stream: "stdout".to_string(),
                        line,
                        progress,
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        let op_err = operation_id.clone();
        let cb_err = Arc::clone(&on_log);
        let tracker_err = Arc::clone(&tracker);
        let err_task = tokio::spawn(async move {
            if let Some(pipe) = stderr {
                let mut reader = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let progress = tracker_err.lock().ok().and_then(|mut t| t.on_line(&line));
                    cb_err(OperationLogEvent {
                        operation_id: op_err.clone(),
                        stream: "stderr".to_string(),
                        line,
                        progress,
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        // Background download monitor: Homebrew 7 suppresses per-byte output when stdout is not a TTY
        // (`curl --silent` + non-TTY DownloadQueue). Watching `HOMEBREW_CACHE/downloads/*.incomplete`
        // surfaces real downloaded bytes, speed, and active bottle names during large transfers.
        let op_mon = operation_id.clone();
        let cb_mon = Arc::clone(&on_log);
        let tracker_mon = Arc::clone(&tracker);
        let tokens_mon = tokens.clone();
        let monitor_task = tokio::spawn(async move {
            let started_at = Instant::now();
            let started_sys = SystemTime::now();
            let downloads_dir = cache_dir.map(|d| d.join("downloads"));
            let baseline_sizes = downloads_dir
                .as_deref()
                .map(snapshot_incomplete_sizes)
                .unwrap_or_default();

            let mut prev_total_bytes: u64 = 0;
            let mut prev_sample_at = Instant::now();
            let mut saw_downloads_dir = downloads_dir.as_ref().is_some_and(|d| d.exists());
            let mut warned_missing_dir = false;
            let mut slow_streak_secs: u64 = 0;

            let mut interval = tokio::time::interval(monitor_interval);
            interval.tick().await; // skip immediate 0ms tick

            loop {
                interval.tick().await;
                let now = Instant::now();
                let dt = now.duration_since(prev_sample_at).as_secs_f64().max(0.1);
                let elapsed_secs = started_at.elapsed().as_secs();

                let mut active_files: Vec<(String, u64)> = Vec::new();
                if let Some(ref dir) = downloads_dir {
                    if dir.exists() {
                        saw_downloads_dir = true;
                        active_files = scan_active_incomplete_downloads(
                            dir,
                            &baseline_sizes,
                            started_sys,
                            &tokens_mon,
                        );
                    } else if saw_downloads_dir && !warned_missing_dir && prev_total_bytes > 0 {
                        warned_missing_dir = true;
                        cb_mon(OperationLogEvent {
                            operation_id: op_mon.clone(),
                            stream: "stderr".to_string(),
                            line: "警告：检测到 Homebrew 下载缓存目录在升级期间被移走，本次下载完成后可能失败，建议取消并重试。".to_string(),
                            progress: None,
                            is_finished: false,
                            succeeded: None,
                        });
                    }
                }

                let total_bytes: u64 = active_files.iter().map(|(_, b)| *b).sum();
                let delta_bytes = total_bytes.saturating_sub(prev_total_bytes);
                let speed_bps = delta_bytes as f64 / dt;

                if !active_files.is_empty() && speed_bps < 30.0 * 1024.0 {
                    slow_streak_secs = slow_streak_secs.saturating_add(dt.round().max(1.0) as u64);
                } else {
                    slow_streak_secs = 0;
                }

                prev_total_bytes = total_bytes;
                prev_sample_at = now;

                let maybe_event = tracker_mon.lock().ok().and_then(|mut t| {
                    t.on_download_snapshot(
                        &active_files,
                        speed_bps,
                        elapsed_secs,
                        slow_streak_secs >= 10,
                    )
                });

                if let Some((line, progress)) = maybe_event {
                    cb_mon(OperationLogEvent {
                        operation_id: op_mon.clone(),
                        stream: "progress".to_string(),
                        line,
                        progress: Some(progress),
                        is_finished: false,
                        succeeded: None,
                    });
                }
            }
        });

        let outcome = tokio::select! {
            status = child.wait() => {
                let ok = status.map(|s| s.success()).unwrap_or(false);
                (ok, false)
            }
            _ = cancel_signal.cancelled() => {
                let _ = terminate_process_group(&mut child, child_pid).await;
                (false, true)
            }
        };

        monitor_task.abort();
        let (succeeded, cancelled) = outcome;
        if cancelled {
            out_task.abort();
            err_task.abort();
        } else {
            let _ = out_task.await;
            let _ = err_task.await;
        }
        drop(askpass_bridge);
        self.cleanup_cancellation(&operation_id);

        let final_line = if cancelled {
            "任务已由用户取消".to_string()
        } else if succeeded {
            if is_adopt {
                "Homebrew Cask 纳管并更新完成".to_string()
            } else if is_install {
                "Homebrew 安装完成".to_string()
            } else {
                "Homebrew 升级完成".to_string()
            }
        } else if is_adopt {
            "Homebrew Cask 纳管更新失败，请查看上方日志".to_string()
        } else if is_install {
            "Homebrew 安装失败，请查看上方日志".to_string()
        } else {
            "Homebrew 升级失败，请查看上方日志".to_string()
        };

        on_log(OperationLogEvent {
            operation_id,
            stream: "status".to_string(),
            line: final_line,
            progress: Some(if succeeded { 1.0 } else { 0.0 }),
            is_finished: true,
            succeeded: Some(succeeded),
        });

        Ok(succeeded)
    }

    fn cleanup_cancellation(&self, operation_id: &str) {
        if let Ok(mut map) = self.cancellations.lock() {
            map.remove(operation_id);
        }
    }
}

enum BrewCommandMode {
    Upgrade {
        is_cask: bool,
    },
    AdoptCask {
        appdir: Option<PathBuf>,
        force_overwrite: bool,
    },
    Install {
        is_cask: bool,
        appdir: Option<PathBuf>,
    },
}

/// Strictly validates Homebrew Formula/Cask tokens (`pkg` or `user/repo/pkg`),
/// blocking path traversal (`..`), leading `/`/`.`/`-`, and local `.rb` Ruby file paths.
pub(crate) fn is_valid_brew_token(token: &str) -> bool {
    if token.is_empty()
        || token.starts_with('-')
        || token.starts_with('/')
        || token.starts_with('.')
        || token.contains("..")
        || token.to_ascii_lowercase().ends_with(".rb")
    {
        return false;
    }
    let segments: Vec<&str> = token.split('/').collect();
    if segments.len() != 1 && segments.len() != 3 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '+' | '-'))
    })
}

fn is_valid_launch_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && label.len() <= 255
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

fn is_valid_bundle_id(bundle_id: &str) -> bool {
    !bundle_id.is_empty()
        && !bundle_id.starts_with('-')
        && bundle_id.contains('.')
        && bundle_id.len() <= 255
        && bundle_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn validate_brew_appdir(dir: &Path) -> Result<(), DomainError> {
    if !dir.is_absolute()
        || dir.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(DomainError::InvalidArgument(format!(
            "非法的 appdir 路径: {}",
            dir.display()
        )));
    }
    let normalized = dir.to_string_lossy().trim_end_matches('/').to_string();
    let mut allowed_roots = vec!["/Applications".to_string()];
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home).join("Applications");
        allowed_roots.push(h.to_string_lossy().trim_end_matches('/').to_string());
    }
    let ok = allowed_roots.iter().any(|root| {
        normalized.eq_ignore_ascii_case(root)
            || normalized
                .to_ascii_lowercase()
                .starts_with(&format!("{}/", root.to_ascii_lowercase()))
    });
    if !ok {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "appdir 仅允许位于 /Applications 或 ~/Applications 下".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn parse_mas_outdated_output(stdout: &str) -> Vec<MasOutdatedEntry> {
    let mut entries = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Format: `497799835  Xcode  (16.2 -> 16.3)`
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(id_str) = parts.next() else { continue };
        let Ok(app_id) = id_str.parse::<u64>() else {
            continue;
        };
        let Some(rest) = parts.next() else { continue };
        let rest = rest.trim();
        let Some(open) = rest.rfind('(') else {
            continue;
        };
        let Some(close) = rest.rfind(')') else {
            continue;
        };
        if close <= open {
            continue;
        }
        let name = rest[..open].trim().to_string();
        let ver_spec = &rest[open + 1..close];
        let Some((old_v, new_v)) = ver_spec.split_once("->") else {
            continue;
        };
        entries.push(MasOutdatedEntry {
            app_id,
            name,
            installed_version: old_v.trim().to_string(),
            latest_version: new_v.trim().to_string(),
        });
    }
    entries
}

fn parse_installer_progress(line: &str) -> Option<f64> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("installer:%")
        && let Ok(pct) = rest.trim().parse::<f64>()
    {
        let clamped = (pct / 100.0).clamp(0.0, 1.0);
        return Some(0.68 + 0.30 * clamped);
    }
    None
}

fn apply_homebrew_env(cmd: &mut Command) {
    cmd.env("HOMEBREW_NO_AUTO_UPDATE", "1");
    cmd.env("HOMEBREW_NO_ENV_HINTS", "1");
    cmd.env("HOMEBREW_CURL_RETRIES", "3");

    // Ensure GUI-launched `.app` bundles (which inherit minimal launchd PATH) can locate brew tools.
    let existing_path = std::env::var("PATH").unwrap_or_default();
    let required_prefixes = ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"];
    let mut parts: Vec<&str> = Vec::new();
    for prefix in required_prefixes {
        if !existing_path.split(':').any(|p| p == prefix) {
            parts.push(prefix);
        }
    }
    if !existing_path.is_empty() {
        parts.push(&existing_path);
    }
    if !parts.is_empty() {
        cmd.env("PATH", parts.join(":"));
    }
}

fn resolve_homebrew_cache_dir() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os("HOMEBREW_CACHE")
        && !custom.is_empty()
    {
        return Some(PathBuf::from(custom));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Caches/Homebrew"))
}

async fn terminate_process_group(
    child: &mut tokio::process::Child,
    child_pid: Option<u32>,
) -> bool {
    #[cfg(unix)]
    if let Some(pid) = child_pid {
        let pgid = -(pid as libc::pid_t);
        // Send SIGINT first so Homebrew 7's DownloadQueue#cancel cleanly interrupts child curl workers.
        let rc = unsafe { libc::kill(pgid, libc::SIGINT) };
        if rc != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EPERM {
                return false;
            }
        }
        let leader_exited = tokio::time::timeout(Duration::from_millis(1200), child.wait())
            .await
            .is_ok();
        if !leader_exited {
            let rc2 = unsafe { libc::kill(pgid, libc::SIGKILL) };
            if rc2 != 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EPERM {
                    return false;
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        }
        if unsafe { libc::kill(pgid, 0) } == 0 {
            unsafe {
                libc::kill(pgid, libc::SIGTERM);
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            if unsafe { libc::kill(pgid, 0) } == 0 {
                unsafe {
                    libc::kill(pgid, libc::SIGKILL);
                }
            }
        }
        return true;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
    true
}

fn snapshot_incomplete_sizes(downloads_dir: &Path) -> HashMap<PathBuf, u64> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir(downloads_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".incomplete"))
            && let Ok(meta) = entry.metadata()
        {
            map.insert(path, meta.len());
        }
    }
    map
}

fn scan_active_incomplete_downloads(
    downloads_dir: &Path,
    baseline: &HashMap<PathBuf, u64>,
    started_sys: SystemTime,
    target_tokens: &[String],
) -> Vec<(String, u64)> {
    let Ok(entries) = fs::read_dir(downloads_dir) else {
        return Vec::new();
    };
    let cutoff = started_sys
        .checked_sub(Duration::from_secs(2))
        .unwrap_or(started_sys);

    let mut active: Vec<(String, u64)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".incomplete") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let len = meta.len();
        let grew = baseline.get(&path).map(|&old| len != old).unwrap_or(true);
        let recent = meta.modified().map(|m| m >= cutoff).unwrap_or(false);
        let pkg_name = parse_incomplete_package_name(name);
        let matches_target = target_tokens
            .iter()
            .any(|t| pkg_name.eq_ignore_ascii_case(t));

        if grew || recent || (matches_target && len > 0) {
            active.push((pkg_name, len));
        }
    }
    active.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    active
}

fn parse_incomplete_package_name(filename: &str) -> String {
    let trimmed = filename.trim_end_matches(".incomplete");
    let mut parts = trimmed.split("--");
    let first = parts.next().unwrap_or(trimmed);
    if let Some(second) = parts.next()
        && !second.is_empty()
    {
        return second.to_string();
    }
    first.to_string()
}

fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_speed_human(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    if bytes_per_sec >= MB {
        format!("{:.1} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.0} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec.max(0.0))
    }
}

struct BrewProgressTracker {
    current: f64,
    expected_tokens: usize,
    manifests_done: usize,
    artifacts_done: usize,
    in_install_phase: bool,
    last_output_at: Instant,
}

impl BrewProgressTracker {
    fn new(expected_tokens: usize) -> Self {
        Self {
            current: 0.05,
            expected_tokens: expected_tokens.max(1),
            manifests_done: 0,
            artifacts_done: 0,
            in_install_phase: false,
            last_output_at: Instant::now(),
        }
    }

    fn advance(&mut self, candidate: f64) -> f64 {
        let clamped = candidate.clamp(0.05, 0.98);
        if clamped > self.current {
            self.current = clamped;
        }
        self.current
    }

    fn on_line(&mut self, line: &str) -> Option<f64> {
        self.last_output_at = Instant::now();
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        // Homebrew 7 DownloadQueue completion lines (`✔︎ Bottle Manifest ...`, `✔︎ Bottle ...`, `✔︎ Cask ...`)
        let is_check_line = trimmed.starts_with('✔') || trimmed.starts_with('✓');
        if is_check_line {
            if lower.contains("json api") {
                return Some(self.advance(0.12));
            }
            if lower.contains("manifest") {
                self.manifests_done += 1;
                let frac = (self.manifests_done as f64) / (self.expected_tokens as f64 + 1.0);
                return Some(self.advance(0.16 + 0.12 * frac.min(1.0)));
            }
            if lower.contains("bottle")
                || lower.contains("cask")
                || lower.contains("formula")
                || lower.contains("download")
            {
                self.artifacts_done += 1;
                let ratio = (self.artifacts_done as f64) / (self.expected_tokens as f64);
                // Smoothly climb from 0.24 up to 0.64 across single or multi-bottle fetches.
                let target = if ratio <= 1.0 {
                    0.24 + 0.36 * ratio
                } else {
                    0.60 + 0.05 * (1.0 - (-(ratio - 1.0)).exp())
                };
                return Some(self.advance(target));
            }
        }

        if lower.contains("downloading homebrew api") {
            Some(self.advance(0.10))
        } else if lower.contains("downloading bottle manifests") {
            Some(self.advance(0.14))
        } else if lower.contains("fetching downloads for")
            || lower.contains("fetching dependency downloads")
            || lower.starts_with("==> fetching")
        {
            Some(self.advance(0.18))
        } else if lower.contains("downloading") {
            Some(self.advance(0.24))
        } else if lower.contains("already downloaded") {
            self.artifacts_done += 1;
            Some(self.advance(0.55))
        } else if lower.contains("verifying")
            || lower.contains("checksum")
            || lower.contains("attestation")
        {
            Some(self.advance(0.68))
        } else if lower.starts_with("==> upgrading")
            || lower.starts_with("==> installing")
            || lower.contains("installing dependencies")
        {
            self.in_install_phase = true;
            Some(self.advance(0.72))
        } else if lower.contains("pouring")
            || lower.contains("installing cask")
            || lower.contains("moving app")
            || lower.contains("installing ")
            || lower.contains("backing ")
        {
            self.in_install_phase = true;
            Some(self.advance(0.82))
        } else if lower.contains("linking")
            || lower.contains("purging")
            || lower.contains("running ")
            || lower.contains("finishing up")
        {
            self.in_install_phase = true;
            Some(self.advance(0.90))
        } else if trimmed.starts_with('🍺')
            || lower.contains("was successfully upgraded")
            || lower.contains("was successfully installed")
            || lower.contains("already installed")
            || lower.contains("caveats")
            || lower.starts_with("==> summary")
        {
            self.in_install_phase = true;
            Some(self.advance(0.95))
        } else {
            None
        }
    }

    fn on_download_snapshot(
        &mut self,
        active_files: &[(String, u64)],
        speed_bps: f64,
        elapsed_secs: u64,
        is_slow: bool,
    ) -> Option<(String, f64)> {
        if !active_files.is_empty() && !self.in_install_phase {
            let total_bytes: u64 = active_files.iter().map(|(_, b)| *b).sum();
            let total_mb = (total_bytes as f64) / (1024.0 * 1024.0);
            let byte_progress = 0.20 + 0.40 * (1.0 - (-total_mb / 120.0).exp());
            let p = self.advance(byte_progress);

            let label = if active_files.len() == 1 {
                active_files[0].0.clone()
            } else {
                format!("{} 等 {} 个包", active_files[0].0, active_files.len())
            };
            let slow_hint = if is_slow {
                " · 当前网络较慢，可检查代理或取消重试"
            } else {
                ""
            };
            let line = if speed_bps >= 512.0 {
                format!(
                    "正在下载 {label}（已下载 {} · {}{slow_hint}）",
                    format_bytes_human(total_bytes),
                    format_speed_human(speed_bps)
                )
            } else {
                format!(
                    "正在下载 {label}（已下载 {} · 等待传输{slow_hint}）",
                    format_bytes_human(total_bytes)
                )
            };
            return Some((line, p));
        }

        if elapsed_secs >= 4 && self.last_output_at.elapsed() >= Duration::from_secs(4) {
            let line = if self.in_install_phase {
                format!("正在解压并写入应用文件（已耗时 {elapsed_secs}s）…")
            } else {
                format!("正在等待 Homebrew 下载/解析元数据（已耗时 {elapsed_secs}s）…")
            };
            return Some((line, self.current));
        }

        None
    }
}

impl OhMyMacEngine {
    // MARK: - Deep Cleanup Facade

    pub fn cleanup_config(&self) -> CleanupConfig {
        self.cleanup.config()
    }

    pub fn save_cleanup_config(&self, config: CleanupConfig) -> Result<CleanupConfig, DomainError> {
        self.cleanup.update_config(config, true)
    }

    pub fn add_cleanup_ignored_path(
        &self,
        path_or_id: String,
    ) -> Result<CleanupConfig, DomainError> {
        self.cleanup.add_ignored_path(path_or_id, true)
    }

    pub fn cached_cleanup_report(&self) -> Option<CleanupScanReport> {
        self.cleanup.cached_report()
    }

    pub async fn scan_deep_cleanup<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.cleanup.scan(override_config, on_progress).await
    }

    pub async fn execute_cleanup_action(
        &self,
        request: &CleanupActionRequest,
    ) -> CleanupActionOutcome {
        self.cleanup.execute_cli_action(request).await
    }
}

#[cfg(test)]
fn estimate_brew_progress(line: &str) -> Option<f64> {
    let mut tracker = BrewProgressTracker::new(1);
    tracker.on_line(line)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn engine_scans_with_progress_events() {
        let engine =
            OhMyMacEngine::with_providers(vec![Arc::new(AppBundleProvider::with_roots(vec![]))]);
        let event_count = AtomicUsize::new(0);
        let items = engine
            .scan_all(|_| {
                event_count.fetch_add(1, Ordering::Relaxed);
            })
            .await
            .expect("scan should succeed");

        assert!(items.is_empty());
        assert!(event_count.load(Ordering::Relaxed) >= 3);
    }

    #[test]
    fn repro_homebrew_7_fetch_lines_must_advance_progress_above_five_percent() {
        let brew7_lines = [
            "==> Fetching downloads for: act, cloc, openjdk@21",
            "✔︎ Bottle Manifest act (0.2.99)",
            "✔︎ Bottle Manifest cloc (2.12)",
            "✔︎ Bottle act (0.2.99)",
            "✔︎ Bottle cloc (2.12)",
            "==> Upgrading act",
            "==> Pouring act--0.2.99.arm64_golden_gate.bottle.tar.gz",
            "🍺  /opt/homebrew/Cellar/act/0.2.99: 8 files, 38.2MB",
        ];

        let mut tracker = BrewProgressTracker::new(3);
        let mut seen: Vec<f64> = Vec::new();
        for line in brew7_lines {
            if let Some(p) = tracker.on_line(line) {
                seen.push(p);
            }
        }

        assert_eq!(seen.len(), brew7_lines.len());
        assert!(
            seen[0] >= 0.15,
            "Fetching downloads heading must advance progress above 5%, got {}",
            seen[0]
        );
        for window in seen.windows(2) {
            assert!(
                window[1] >= window[0],
                "progress must be monotonic: {} -> {}",
                window[0],
                window[1]
            );
        }
        assert!(
            seen[4] >= 0.40,
            "completed bottles should climb toward install phase, got {}",
            seen[4]
        );
        assert!(seen.last().copied().unwrap_or(0.0) >= 0.95);
        assert!(estimate_brew_progress("==> Fetching downloads for: act").unwrap_or(0.0) > 0.05);
    }

    #[tokio::test]
    async fn silent_download_emits_live_byte_progress_heartbeat() {
        let tmp = std::env::temp_dir().join(format!("omm-brew-monitor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let cache_dir = tmp.join("cache");
        let downloads_dir = cache_dir.join("downloads");
        fs::create_dir_all(&downloads_dir).unwrap();

        let script_path = tmp.join("fake-brew.sh");
        let script = format!(
            "#!/bin/sh\n\
             echo '==> Fetching downloads for: openjdk@21' >&2\n\
             dd if=/dev/zero of='{}/abc123--openjdk@21--21.0.13.1.bottle.tar.gz.incomplete' bs=1048576 count=4 2>/dev/null\n\
             sleep 0.45\n\
             dd if=/dev/zero of='{}/abc123--openjdk@21--21.0.13.1.bottle.tar.gz.incomplete' bs=1048576 count=8 2>/dev/null\n\
             sleep 0.35\n\
             rm -f '{}/abc123--openjdk@21--21.0.13.1.bottle.tar.gz.incomplete'\n\
             echo '✔︎ Bottle openjdk@21 (21.0.13.1)' >&2\n\
             echo '==> Pouring openjdk@21--21.0.13.1.bottle.tar.gz'\n\
             exit 0\n",
            downloads_dir.display(),
            downloads_dir.display(),
            downloads_dir.display()
        );
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let events = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
        let events_cb = Arc::clone(&events);
        let engine = OhMyMacEngine::with_providers(vec![]);

        let ok = engine
            .run_brew_upgrade_with_config(
                "op-silent-dl".to_string(),
                vec!["openjdk@21".to_string()],
                false,
                &script_path,
                Some(cache_dir),
                Duration::from_millis(120),
                None,
                move |evt| {
                    events_cb.lock().unwrap().push(evt);
                },
            )
            .await
            .expect("upgrade should run");

        let _ = fs::remove_dir_all(&tmp);

        assert!(ok);
        let recorded = events.lock().unwrap();
        let progress_events: Vec<&OperationLogEvent> =
            recorded.iter().filter(|e| e.stream == "progress").collect();
        assert!(
            !progress_events.is_empty(),
            "expected live byte progress heartbeat during silent curl download"
        );
        assert!(
            progress_events
                .iter()
                .any(|e| e.line.contains("openjdk@21") && e.progress.unwrap_or(0.0) > 0.20),
            "expected progress event mentioning openjdk@21 and >20% progress, got: {:?}",
            progress_events
        );
    }

    #[tokio::test]
    async fn cancel_operation_terminates_grandchild_processes() {
        let tmp = std::env::temp_dir().join(format!("omm-brew-cancel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let pid_file = tmp.join("grandchild.pid");
        let script_path = tmp.join("fake-brew-cancel.sh");
        let script = format!(
            "#!/bin/sh\n\
             sleep 30 &\n\
             echo $! > '{}'\n\
             wait\n",
            pid_file.display()
        );
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let engine = Arc::new(OhMyMacEngine::with_providers(vec![]));
        let engine_cancel = Arc::clone(&engine);
        let pid_file_wait = pid_file.clone();

        let cancel_handle = tokio::spawn(async move {
            for _ in 0..50 {
                if pid_file_wait.exists()
                    && let Ok(text) = fs::read_to_string(&pid_file_wait)
                    && let Ok(pid) = text.trim().parse::<i32>()
                {
                    engine_cancel.cancel_operation("op-cancel-pg");
                    return Some(pid);
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            None
        });

        let started = Instant::now();
        let ok = engine
            .run_brew_upgrade_with_config(
                "op-cancel-pg".to_string(),
                vec!["openjdk@21".to_string()],
                false,
                &script_path,
                Some(tmp.join("cache")),
                Duration::from_millis(200),
                None,
                |_| {},
            )
            .await
            .expect("cancelled op returns Ok(false)");

        let grandchild_pid = cancel_handle
            .await
            .unwrap()
            .expect("grandchild pid should be recorded");
        let _ = fs::remove_dir_all(&tmp);

        assert!(!ok, "cancelled operation must report succeeded = false");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "cancel should complete quickly"
        );

        // Verify grandchild process in the process group was terminated (not orphaned).
        tokio::time::sleep(Duration::from_millis(100)).await;
        let still_alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
        assert!(
            !still_alive,
            "grandchild pid {grandchild_pid} must not survive cancellation"
        );
    }

    #[tokio::test]
    async fn run_brew_upgrade_injects_sudo_askpass_and_passes_password_without_logging_it() {
        let tmp = std::env::temp_dir().join(format!("omm-brew-sudo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let script_path = tmp.join("fake-brew-sudo.sh");
        let script = "#!/bin/sh\n\
            if [ -z \"$SUDO_ASKPASS\" ]; then\n\
              echo 'sudo: a password is required' >&2\n\
              exit 1\n\
            fi\n\
            PW=\"$($SUDO_ASKPASS 'Password:')\"\n\
            if [ \"$PW\" = 'my-admin-pass-99' ]; then\n\
              echo '==> Installing Cask prosys-opc-ua-browser'\n\
              echo '🍺  prosys-opc-ua-browser was successfully upgraded!'\n\
              exit 0\n\
            else\n\
              echo 'sudo: incorrect password' >&2\n\
              exit 1\n\
            fi\n";
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let events = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
        let events_cb = Arc::clone(&events);
        let engine = OhMyMacEngine::with_providers(vec![]);
        let askpass: SudoAskpassCallback = Arc::new(|req| {
            assert_eq!(req.operation_id, "op-sudo-ok");
            assert_eq!(req.attempt, 1);
            Some("my-admin-pass-99".to_string())
        });

        let ok = engine
            .run_brew_upgrade_with_config(
                "op-sudo-ok".to_string(),
                vec!["prosys-opc-ua-browser".to_string()],
                true,
                &script_path,
                Some(tmp.join("cache")),
                Duration::from_millis(500),
                Some(askpass),
                move |evt| events_cb.lock().unwrap().push(evt),
            )
            .await
            .expect("sudo upgrade should run");

        let _ = fs::remove_dir_all(&tmp);

        assert!(ok, "fake sudo cask upgrade must succeed via SUDO_ASKPASS");
        let recorded = events.lock().unwrap();
        assert!(
            recorded
                .iter()
                .all(|e| !e.line.contains("my-admin-pass-99")),
            "password must NEVER appear in streamed operation logs"
        );
    }

    #[tokio::test]
    async fn adopt_cask_invokes_install_cask_force_and_custom_appdir() {
        let tmp = std::env::temp_dir().join(format!("omm-brew-adopt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let args_file = tmp.join("captured-args.txt");
        let script_path = tmp.join("fake-brew-adopt.sh");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > '{}'\n\
             echo '==> Downloading https://example.com/Blender.dmg'\n\
             echo '==> Installing Cask blender'\n\
             echo '==> Moving App Blender.app to /Users/demo/Applications/Blender.app'\n\
             echo '🍺  blender was successfully installed!'\n\
             exit 0\n",
            args_file.display()
        );
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let engine = OhMyMacEngine::with_providers(vec![]);
        let ok = engine
            .run_brew_command_with_config(
                "op-adopt-1".to_string(),
                BrewCommandMode::AdoptCask {
                    appdir: Some(PathBuf::from("/Users/demo/Applications")),
                    force_overwrite: true,
                },
                vec!["blender".to_string()],
                &script_path,
                Some(tmp.join("cache")),
                Duration::from_millis(500),
                None,
                |_| {},
            )
            .await
            .expect("adopt cask should run");

        let captured = fs::read_to_string(&args_file).unwrap_or_default();
        let _ = fs::remove_dir_all(&tmp);

        assert!(ok);
        let lines: Vec<&str> = captured.lines().collect();
        assert_eq!(
            lines,
            vec![
                "install",
                "--cask",
                "--force",
                "--appdir=/Users/demo/Applications",
                "blender"
            ]
        );
    }

    #[test]
    fn brew_token_validator_rejects_paths_and_ruby_files() {
        assert!(is_valid_brew_token("blender"));
        assert!(is_valid_brew_token("openjdk@21"));
        assert!(is_valid_brew_token("oven-sh/bun/bun"));
        assert!(!is_valid_brew_token("/tmp/evil.rb"));
        assert!(!is_valid_brew_token("../../evil.rb"));
        assert!(!is_valid_brew_token("evil.rb"));
        assert!(!is_valid_brew_token("-flag"));
        assert!(!is_valid_brew_token("a/b"));
    }

    #[test]
    fn mas_outdated_parser_extracts_ids_and_versions() {
        let raw = "497799835  Xcode  (16.2 -> 16.3)\n1295203466 Windows App (11.1.0 -> 11.1.2)\n";
        let parsed = parse_mas_outdated_output(raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].app_id, 497799835);
        assert_eq!(parsed[0].name, "Xcode");
        assert_eq!(parsed[0].installed_version, "16.2");
        assert_eq!(parsed[0].latest_version, "16.3");
        assert_eq!(parsed[1].app_id, 1295203466);
        assert_eq!(parsed[1].latest_version, "11.1.2");
    }

    #[test]
    fn installer_progress_parser_maps_percentages() {
        assert_eq!(parse_installer_progress("installer:%0.000000"), Some(0.68));
        assert!((parse_installer_progress("installer:%50.0").unwrap() - 0.83).abs() < 1e-6);
        assert!((parse_installer_progress("installer:%100.0").unwrap() - 0.98).abs() < 1e-6);
        assert_eq!(
            parse_installer_progress("installer:PHASE:Moving items"),
            None
        );
    }
}
