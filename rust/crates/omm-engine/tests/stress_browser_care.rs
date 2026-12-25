//! 浏览器管家（Browser Care）高容量 1500 标签快照解析与并发 Unix 套接字派发压力测试。

use std::error::Error;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use omm_domain::{BrowserCareActionKind, BrowserCareActionRequest, ChromiumBrowserKind};
use omm_engine::{
    NativeActionResultPayload, NativeInboundMessage, NativeTelemetryDomain, NativeTelemetryPayload,
    OhMyMacEngine, ensure_secure_bridge_dir, parse_native_inbound_bytes, read_async_native_frame,
    read_browser_snapshots, socket_path_for_browser, verify_unix_peer_uid,
    write_async_native_frame, write_snapshot_atomic,
};
use tempfile::TempDir;
use tokio::net::UnixListener;

type TestResult = Result<(), Box<dyn Error>>;

const STRESS_TOTAL_TABS: u32 = 1_500; // 高容量快照压测声明的标签页总数
const STRESS_DOMAIN_COUNT: usize = 400; // 高容量快照压测构造的域名聚合桶数量
const CONCURRENT_IPC_WORKERS: usize = 16; // 本地套接字并发动作派发压测协程数

/// 验证 1500 标签、400 域名高容量遥测快照的帧校验、原子持久化与读取在严格时延预算内完成。
#[test]
fn high_volume_1500_tab_snapshot_framing_and_ingestion_stays_fast() -> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = tmp.path().join("stress-bridge");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

    let domains: Vec<NativeTelemetryDomain> = (0..STRESS_DOMAIN_COUNT)
        .map(|i| NativeTelemetryDomain {
            domain: format!("workspace-{i:03}.example.dev"),
            tab_count: 4,
            duplicate_count: 1,
            inactive_count: 2,
            closable_count: 3,
        })
        .collect();

    let raw_json = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": now,
        "total_tabs": STRESS_TOTAL_TABS,
        "active_tabs": 4,
        "pinned_tabs": 12,
        "audible_tabs": 2,
        "discarded_tabs": 210,
        "duplicate_tabs": 320,
        "inactive_tabs": 640,
        "domains": domains,
    });
    let encoded = serde_json::to_vec(&raw_json)?;

    let start = Instant::now();
    for _ in 0..25 {
        let parsed = parse_native_inbound_bytes(&encoded)?;
        match parsed {
            NativeInboundMessage::TelemetrySnapshot(payload) => {
                let _ = write_snapshot_atomic(&bridge_dir, &payload)?;
            }
            other => return Err(format!("unexpected parsed message: {other:?}").into()),
        }
    }
    let (snaps, warnings) = read_browser_snapshots(&bridge_dir, now, 180);
    let elapsed = start.elapsed();

    assert!(warnings.is_empty());
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].total_tabs, STRESS_TOTAL_TABS);
    assert_eq!(snaps[0].domains.len(), STRESS_DOMAIN_COUNT);
    assert!(
        elapsed < Duration::from_secs(3),
        "high-volume snapshot ingestion exceeded 3s budget: {elapsed:?}"
    );
    Ok(())
}

/// 验证 16 路并发动作请求通过本地同 UID Unix 域套接字派发与回执往返零死锁且低延迟。
#[tokio::test]
async fn concurrent_socket_action_dispatch_completes_without_deadlock() -> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = ensure_secure_bridge_dir(&tmp.path().join("ipc"))?;
    let sock_path = socket_path_for_browser(&bridge_dir, ChromiumBrowserKind::Chrome);
    let listener = UnixListener::bind(&sock_path)?;

    let server_handle = tokio::spawn(async move {
        for _ in 0..CONCURRENT_IPC_WORKERS {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if verify_unix_peer_uid(&stream).is_err() {
                    return;
                }
                let Ok(Some(req_bytes)) = read_async_native_frame(&mut stream).await else {
                    return;
                };
                let Ok(req_val) = serde_json::from_slice::<serde_json::Value>(&req_bytes) else {
                    return;
                };
                let request_id = req_val["request_id"].as_str().unwrap_or("req").to_string();
                let reply = NativeActionResultPayload {
                    request_id,
                    browser: ChromiumBrowserKind::Chrome,
                    action: "close_duplicates".to_string(),
                    succeeded: true,
                    affected_tabs: 3,
                    skipped_protected_tabs: 1,
                    summary: "Closed 3 duplicate tabs".to_string(),
                    error: None,
                    snapshot: None,
                };
                if let Ok(encoded) = serde_json::to_vec(&reply) {
                    let _ = write_async_native_frame(&mut stream, &encoded).await;
                }
            });
        }
    });

    let engine = std::sync::Arc::new(OhMyMacEngine::new_in_memory()?);
    let start = Instant::now();
    let mut handles = Vec::with_capacity(CONCURRENT_IPC_WORKERS);
    for _ in 0..CONCURRENT_IPC_WORKERS {
        let eng = std::sync::Arc::clone(&engine);
        let dir = bridge_dir.clone();
        handles.push(tokio::spawn(async move {
            eng.execute_browser_care_action_in(
                &dir,
                BrowserCareActionRequest {
                    action: BrowserCareActionKind::CloseDuplicates,
                    browser: Some(ChromiumBrowserKind::Chrome),
                    min_idle_minutes: 30,
                    domain: None,
                },
            )
            .await
        }));
    }

    for handle in handles {
        let result = handle.await??;
        assert!(result.succeeded);
        assert_eq!(result.affected_tabs, 3);
        assert_eq!(result.skipped_protected_tabs, 1);
    }
    server_handle.await?;

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "concurrent socket action dispatch exceeded 3s budget: {elapsed:?}"
    );
    let _ = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Chrome,
        updated_epoch_secs: 0,
        total_tabs: 0,
        active_tabs: 0,
        pinned_tabs: 0,
        audible_tabs: 0,
        discarded_tabs: 0,
        duplicate_tabs: 0,
        inactive_tabs: 0,
        domains: Vec::new(),
        tabs: Vec::new(),
    };
    Ok(())
}
