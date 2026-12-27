//! 定义全部八项系统维护任务的元数据目录与安全默认预选策略。

use omm_domain::{MaintenanceRiskLevel, MaintenanceTaskDescriptor, MaintenanceTaskId};

/// 返回按展示顺序排列的全部八项系统性能维护任务描述列表。
pub fn default_task_descriptors() -> Vec<MaintenanceTaskDescriptor> {
    let mut tasks = privileged_or_review_descriptors();
    tasks.extend(safe_recommended_descriptors());
    tasks
}

/// 统计维护任务目录中允许默认安全预选的任务数量。
pub fn recommended_task_count(tasks: &[MaintenanceTaskDescriptor]) -> u32 {
    tasks
        .iter()
        .filter(|task| task.recommended_selected)
        .count() as u32
}

/// 构造需要管理员权限或人工复核确认的四项系统维护任务描述。
fn privileged_or_review_descriptors() -> Vec<MaintenanceTaskDescriptor> {
    vec![
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::FreeUpRam,
            title: "释放活跃与文件缓存内存".to_string(),
            summary: "采集前后内存指标并尝试通过 purge 释放非活跃磁盘缓存，返回前后可用内存对比。"
                .to_string(),
            risk: MaintenanceRiskLevel::RequiresAdmin,
            requires_admin: true,
            supports_volume_selection: false,
            recommended_selected: false,
            privilege_note: Some(
                "在 macOS 上 /usr/sbin/purge 需要管理员权限，运行时将自动弹出管理员授权（或经由已启用的特权助手执行）。"
                    .to_string(),
            ),
        },
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::FlushDnsCache,
            title: "刷新 DNS 缓存".to_string(),
            summary: "清理系统目录服务缓存并向 mDNSResponder 发送重载信号，排查域名解析异常与网络卡顿。"
                .to_string(),
            risk: MaintenanceRiskLevel::RequiresAdmin,
            requires_admin: true,
            supports_volume_selection: false,
            recommended_selected: false,
            privilege_note: Some(
                "dscacheutil 可在普通权限运行；向 mDNSResponder 发送 HUP 重载信号需要管理员权限，运行时将自动请求授权。"
                    .to_string(),
            ),
        },
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::ReindexSpotlight,
            title: "重建 Spotlight 搜索索引".to_string(),
            summary: "查询选定 APFS/HFS 用户卷的 Spotlight 索引状态并触发重建，修复搜索缺失或结果陈旧。"
                .to_string(),
            risk: MaintenanceRiskLevel::RequiresAdmin,
            requires_admin: true,
            supports_volume_selection: true,
            recommended_selected: false,
            privilege_note: Some(
                "严格排除 SIP 与系统保留卷；执行 /usr/bin/mdutil -E 重建索引需要管理员权限，运行时将自动请求授权。"
                    .to_string(),
            ),
        },
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::FreeUpPurgeableSpace,
            title: "释放 APFS 可清除空间".to_string(),
            summary: "评估启动盘 APFS 可用与可清除容量，并安全瘦身本地 Time Machine 快照（绝不写入大临时文件）。"
                .to_string(),
            risk: MaintenanceRiskLevel::DestructiveReview,
            requires_admin: false,
            supports_volume_selection: false,
            recommended_selected: false,
            privilege_note: Some(
                "将清理旧的本地 APFS 快照（不影响外置备份盘），需显式勾选确认；权限不足时给出终端指令。"
                    .to_string(),
            ),
        },
    ]
}

/// 构造默认允许安全预选的四项用户级系统维护任务描述。
fn safe_recommended_descriptors() -> Vec<MaintenanceTaskDescriptor> {
    vec![
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::SpeedUpMail,
            title: "加速 Apple Mail 邮箱索引".to_string(),
            summary: "确认 Apple Mail 已退出后创建 0700 私有同卷备份，对 Envelope Index 执行 SQLite VACUUM 压缩与完整性校验。"
                .to_string(),
            risk: MaintenanceRiskLevel::Safe,
            requires_admin: false,
            supports_volume_selection: false,
            recommended_selected: true,
            privilege_note: Some(
                "访问 ~/Library/Mail 需要完全磁盘访问权限 (FDA)；若 Apple Mail 正在运行将自动安全拦截。"
                    .to_string(),
            ),
        },
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::VerifyStartupDisk,
            title: "只读校验启动磁盘".to_string(),
            summary: "严格以只读模式执行 diskutil verifyVolume / 检查启动卷文件系统健康，绝不写入系统卷。"
                .to_string(),
            risk: MaintenanceRiskLevel::Safe,
            requires_admin: false,
            supports_volume_selection: false,
            recommended_selected: true,
            privilege_note: None,
        },
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::RepairHomePermissionsAndLaunchServices,
            title: "修复主目录权限与 Launch Services".to_string(),
            summary: "重建当前用户域 Launch Services 打开方式注册表，并安全审计修复用户主目录顶层权限。"
                .to_string(),
            risk: MaintenanceRiskLevel::Safe,
            requires_admin: false,
            supports_volume_selection: false,
            recommended_selected: true,
            privilege_note: Some(
                "仅作用于当前用户域与 $HOME 顶层常规目录，绝不修改 /System、SIP 或敏感凭据目录。"
                    .to_string(),
            ),
        },
        MaintenanceTaskDescriptor {
            id: MaintenanceTaskId::PeriodicMaintenance,
            title: "现代系统定期维护".to_string(),
            summary: "适配 macOS 15/26：重置当前用户字体缓存、统计用户诊断日志轮转状态并刷新安全缓存摘要。"
                .to_string(),
            risk: MaintenanceRiskLevel::Safe,
            requires_admin: false,
            supports_volume_selection: false,
            recommended_selected: true,
            privilege_note: None,
        },
    ]
}
