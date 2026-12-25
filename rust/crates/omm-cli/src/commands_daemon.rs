//! 处理 `omm daemon` 后台健康告警、废纸篓残留提议与只读定时计划任务子命令执行逻辑。

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{ScheduleFrequency, ScheduledTaskKind};
use omm_engine::OhMyMacEngine;

use crate::args_daemon::{
    DaemonAlertsCommand, DaemonAlertsConfigArgs, DaemonAlertsListArgs, DaemonCommand,
    DaemonScheduleCommand, DaemonScheduleConfigArgs, DaemonScheduleRunArgs,
};
use crate::output::print_json_result;

/// 将任意可序列化对象格式化为带缩进的 JSON 文本输出至标准输出。
fn print_json<T: serde::Serialize>(value: &T) -> ExitCode {
    print_json_result(serde_json::to_string_pretty(value))
}

/// 路由执行全部 `omm daemon` 后台守护子命令。
pub async fn run_daemon(engine: &OhMyMacEngine, action: DaemonCommand, json: bool) -> ExitCode {
    match action {
        DaemonCommand::Alerts { action } => run_daemon_alerts(engine, action, json),
        DaemonCommand::Schedule { action } => run_daemon_schedule(engine, action, json).await,
        DaemonCommand::TrashOffers { active_only } => {
            run_daemon_trash_offers(engine, active_only, json)
        }
    }
}

/// 分发执行健康告警配置读写、告警列表查询与单条告警确认命令。
fn run_daemon_alerts(engine: &OhMyMacEngine, action: DaemonAlertsCommand, json: bool) -> ExitCode {
    match action {
        DaemonAlertsCommand::Config(args) => run_alerts_config(engine, args, json),
        DaemonAlertsCommand::List(args) => run_alerts_list(engine, args, json),
        DaemonAlertsCommand::Ack { id } => run_alerts_ack(engine, &id, json),
    }
}

/// 读取或按传入参数增量更新持久化健康告警阈值配置。
fn run_alerts_config(engine: &OhMyMacEngine, args: DaemonAlertsConfigArgs, json: bool) -> ExitCode {
    let mut cfg = match engine.health_alert_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut mutated = false;
    if let Some(v) = args.enabled {
        cfg.enabled = v;
        mutated = true;
    }
    if let Some(v) = args.low_disk_percent {
        cfg.low_disk_free_percent_threshold = v;
        mutated = true;
    }
    if let Some(v) = args.low_disk_gb {
        cfg.low_disk_free_gb_threshold = v;
        mutated = true;
    }
    if let Some(v) = args.trash_gb {
        cfg.trash_overflow_gb_threshold = v;
        mutated = true;
    }
    if let Some(v) = args.memory_percent {
        cfg.memory_pressure_percent_threshold = v;
        mutated = true;
    }
    if let Some(v) = args.memory_samples {
        cfg.memory_pressure_sustained_samples = v;
        mutated = true;
    }
    if let Some(v) = args.hung_apps {
        cfg.hung_app_alerts_enabled = v;
        mutated = true;
    }
    if let Some(v) = args.malware {
        cfg.malware_alerts_enabled = v;
        mutated = true;
    }
    if let Some(v) = args.trash_watcher {
        cfg.trash_app_watcher_enabled = v;
        mutated = true;
    }
    if let Some(v) = args.cooldown_minutes {
        cfg.cooldown_minutes = v;
        mutated = true;
    }

    let final_cfg = if mutated {
        match engine.save_health_alert_config(cfg) {
            Ok(saved) => saved,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        cfg
    };

    if json {
        return print_json(&final_cfg);
    }
    println!(
        "Health Alerts: enabled={}, low_disk={} % / {} GB, trash={} GB, mem={} % x{}, hung_apps={}, malware={}, trash_watcher={}, cooldown={} min",
        final_cfg.enabled,
        final_cfg.low_disk_free_percent_threshold,
        final_cfg.low_disk_free_gb_threshold,
        final_cfg.trash_overflow_gb_threshold,
        final_cfg.memory_pressure_percent_threshold,
        final_cfg.memory_pressure_sustained_samples,
        final_cfg.hung_app_alerts_enabled,
        final_cfg.malware_alerts_enabled,
        final_cfg.trash_app_watcher_enabled,
        final_cfg.cooldown_minutes
    );
    ExitCode::SUCCESS
}

/// 列出持久化保存的后台健康告警事件列表。
fn run_alerts_list(engine: &OhMyMacEngine, args: DaemonAlertsListArgs, json: bool) -> ExitCode {
    let alerts = match engine.list_health_alerts(args.limit, args.active_only) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json(&alerts);
    }
    if alerts.is_empty() {
        println!("No health alerts recorded.");
        return ExitCode::SUCCESS;
    }
    for alert in alerts {
        println!(
            "[{}] ({}) {} — {} [ack={}]",
            alert.severity.as_str(),
            alert.kind.as_str(),
            alert.title,
            alert.detail,
            alert.acknowledged
        );
    }
    ExitCode::SUCCESS
}

/// 将指定编号的后台健康告警标记为已确认忽略。
fn run_alerts_ack(engine: &OhMyMacEngine, alert_id: &str, json: bool) -> ExitCode {
    match engine.acknowledge_health_alert(alert_id) {
        Ok(acknowledged) => {
            if json {
                return print_json(&serde_json::json!({
                    "id": alert_id,
                    "acknowledged": acknowledged,
                }));
            }
            if acknowledged {
                println!("Acknowledged alert {alert_id}.");
                ExitCode::SUCCESS
            } else {
                eprintln!("Alert not found: {alert_id}");
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 列出持久化保存的废纸篓 `.app` 卸载残留清理提议。
fn run_daemon_trash_offers(engine: &OhMyMacEngine, active_only: bool, json: bool) -> ExitCode {
    let offers = match engine.list_trash_app_leftover_offers(active_only) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json(&offers);
    }
    if offers.is_empty() {
        println!("No Trash .app leftover offers recorded.");
        return ExitCode::SUCCESS;
    }
    for offer in offers {
        println!(
            "{} ({}) — {} leftover(s), {} bytes [dismissed={}]",
            offer.app_name,
            offer.id,
            offer.leftover_paths.len(),
            offer.total_leftover_bytes,
            offer.dismissed
        );
    }
    ExitCode::SUCCESS
}

/// 分发执行只读定时计划任务规则查询、规则更新与立即只读执行子命令。
async fn run_daemon_schedule(
    engine: &OhMyMacEngine,
    action: DaemonScheduleCommand,
    json: bool,
) -> ExitCode {
    match action {
        DaemonScheduleCommand::List => run_schedule_list(engine, json),
        DaemonScheduleCommand::Config(args) => run_schedule_config(engine, args, json),
        DaemonScheduleCommand::Run(args) => run_schedule_execute(engine, args, json).await,
    }
}

/// 列出全部持久化只读定时计划任务规则。
fn run_schedule_list(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let rules = match engine.list_scheduled_task_rules() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json(&rules);
    }
    for rule in rules {
        println!(
            "{} ({}) enabled={} frequency={} hour={:02}:00 read_only={}",
            rule.id,
            rule.kind.as_str(),
            rule.enabled,
            rule.frequency.as_str(),
            rule.preferred_hour,
            rule.read_only_enforced
        );
    }
    ExitCode::SUCCESS
}

/// 按传入参数更新单条只读定时计划任务规则并强制保留只读标记。
fn run_schedule_config(
    engine: &OhMyMacEngine,
    args: DaemonScheduleConfigArgs,
    json: bool,
) -> ExitCode {
    let kind = match ScheduledTaskKind::parse_str(&args.task) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let rules = match engine.list_scheduled_task_rules() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let Some(mut target) = rules.into_iter().find(|r| r.kind == kind) else {
        eprintln!("Error: scheduled task rule not found");
        return ExitCode::FAILURE;
    };
    if let Some(enabled) = args.enabled {
        target.enabled = enabled;
    }
    if let Some(raw_freq) = args.frequency {
        match ScheduleFrequency::parse_str(&raw_freq) {
            Ok(freq) => target.frequency = freq,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(hour) = args.hour {
        target.preferred_hour = hour;
    }
    target.read_only_enforced = true;
    match engine.save_scheduled_task_rule(target) {
        Ok(saved) => {
            if json {
                print_json(&saved)
            } else {
                println!(
                    "Saved {} (enabled={}, frequency={}, read_only={}).",
                    saved.kind.as_str(),
                    saved.enabled,
                    saved.frequency.as_str(),
                    saved.read_only_enforced
                );
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 立即以严格只读模式执行指定的定时计划任务并输出结果。
async fn run_schedule_execute(
    engine: &OhMyMacEngine,
    args: DaemonScheduleRunArgs,
    json: bool,
) -> ExitCode {
    let kind = match ScheduledTaskKind::parse_str(&args.task) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    match engine.execute_scheduled_task(kind, now).await {
        Ok(result) => {
            if json {
                print_json(&result)
            } else {
                println!(
                    "[{}] {} (findings={}, reclaimable={} B, deleted={})",
                    result.status,
                    result.summary,
                    result.findings_count,
                    result.reclaimable_bytes,
                    result.files_deleted_count
                );
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}
