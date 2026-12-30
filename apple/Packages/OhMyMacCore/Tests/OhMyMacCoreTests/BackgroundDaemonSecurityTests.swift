// 验证后台守护协调器的只读计划任务不可删文件边界、符号链接与受保护路径拦截以及无头 XCTest 通知隔离安全契约。

import Foundation
import Testing

@testable import OhMyMacCore

/// 以线程安全方式统计移入废纸篓回调触发次数的测试计数器。
private final class AtomicTrashCounter: @unchecked Sendable {
  private let lock = NSLock()
  private var count = 0

  /// 递增一次废纸篓回调计数。
  func increment() {
    lock.withLock { count += 1 }
  }

  /// 读取当前累计触发次数。
  func value() -> Int {
    lock.withLock { count }
  }
}

/// 后台守护安全对抗测试套件。
@Suite("BackgroundDaemonSecurityTests")
struct BackgroundDaemonSecurityTests {
  /// 验证废纸篓应用残留清理严格拦截符号链接与受保护系统路径，绝不调用废纸篓删除受保护或伪造目标。
  @MainActor
  @Test("Leftover cleanup rejects symlinks and protected system paths before trashing")
  func leftoverCleanupRejectsSymlinksAndProtectedPaths() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-daemon-sec-\(UUID().uuidString)", isDirectory: true)
    let realTarget = tempRoot.appendingPathComponent("real_secret.txt")
    let symlinkArtifact = tempRoot.appendingPathComponent("evil_link")
    try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    try Data("top-secret".utf8).write(to: realTarget)
    try FileManager.default.createSymbolicLink(at: symlinkArtifact, withDestinationURL: realTarget)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let engine = try RustOhMyMacEngine(inMemory: true)
    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:sec-1",
      appName: "MaliciousOffer",
      bundleID: "com.evil.offer",
      trashedAppPath: "/Users/demo/.Trash/MaliciousOffer.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:symlink",
          path: symlinkArtifact.path,
          displayName: "evil_link",
          sizeBytes: 100,
          confidence: .exact,
          category: .cache,
          reason: "tampered symlink",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
        AssociatedArtifact(
          id: "art:system",
          path: "/System/Applications/Safari.app",
          displayName: "Safari.app",
          sizeBytes: 100,
          confidence: .exact,
          category: .userData,
          reason: "forged system path",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
        AssociatedArtifact(
          id: "art:marked-protected",
          path: realTarget.path,
          displayName: "real_secret.txt",
          sizeBytes: 10,
          confidence: .exact,
          category: .userData,
          reason: "protected artifact",
          isProtected: true,
          requiresAdmin: false,
          safeToClean: false
        ),
      ],
      totalLeftoverBytes: 210,
      detectedAtEpochSecs: 1_770_700_000
    )

    let counter = AtomicTrashCounter()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { _ in
        counter.increment()
        return nil
      }, mutationBus: WorkspaceMutationBus()
    )

    let outcome = await coordinator.cleanTrashAppLeftovers(offer: offer)
    #expect(outcome.removedCount == 0)
    #expect(outcome.skippedOrFailedCount == 2)
    #expect(counter.value() == 0)
    #expect(FileManager.default.fileExists(atPath: realTarget.path))
    let preservedContent = try String(contentsOf: realTarget, encoding: .utf8)
    #expect(preservedContent == "top-secret")
  }

  /// 验证通过真实 Rust UniFFI 内存引擎保存计划规则时 `readOnlyEnforced` 不可被篡改关闭且执行删除计数恒为零。
  @MainActor
  @Test("Rust FFI scheduled rules enforce readOnlyEnforced=true and zero file deletion")
  func rustFfiScheduledTasksEnforceReadOnlyAndZeroDeletes() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let poster = InMemoryUserNotificationPoster()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: poster,
      clock: { 1_770_700_500 }, mutationBus: WorkspaceMutationBus()
    )

    await coordinator.refreshState()
    #expect(coordinator.scheduledTaskRules.count == 2)
    let allInitialReadOnly = coordinator.scheduledTaskRules.allSatisfy(\.readOnlyEnforced)
    #expect(allInitialReadOnly)

    let tampered = ScheduledTaskRule(
      id: "sched:malware_rule_db_check",
      kind: .malwareRuleDbCheck,
      enabled: true,
      frequency: .daily,
      preferredHour: 2,
      readOnlyEnforced: false
    )
    #expect(tampered.readOnlyEnforced)
    await coordinator.updateScheduledTaskRule(tampered)
    let reloaded = try engine.listScheduledTaskRules()
    let allReloadedReadOnly = reloaded.allSatisfy(\.readOnlyEnforced)
    #expect(allReloadedReadOnly)

    let run = await coordinator.runScheduledTaskNow(kind: .malwareRuleDbCheck)
    #expect(run != nil)
    #expect(run?.filesDeletedCount == 0)
    #expect(run?.status == "succeeded")
  }

  /// 验证 XCTest 运行环境下 SystemUserNotificationPoster 静默降级绝不触碰宿主机 UNUserNotificationCenter。
  @MainActor
  @Test("SystemUserNotificationPoster stays strictly no-op under XCTest environment")
  func systemNotificationPosterIsSafeUnderXCTest() async {
    let poster = SystemUserNotificationPoster(isRunningUnderTests: true)
    poster.registerCategories()
    await poster.requestAuthorizationIfNeeded()
    await poster.postHealthAlert(MockOhMyMacEngine.makeSampleHealthAlerts()[0])
    await poster.postTrashLeftoverOffer(MockOhMyMacEngine.makeSampleTrashLeftoverOffers()[0])
    #expect(
      DaemonNotificationCenterDelegate.installIfAllowed(
        responseHandler: { _, _ in },
        isRunningUnderTests: true
      ) == nil
    )
  }

  /// 验证反序列化篡改了 `readOnlyEnforced: false` 的 JSON 时 Swift 解码器无条件强制只读保护，且清理拒绝应用本体与包内路径。
  @MainActor
  @Test(
    "ScheduledTaskRule decoder enforces readOnlyEnforced=true and trashing rejects appBinary/bundle paths"
  )
  func decoderForcesReadOnlyAndCleanupRejectsAppBinaryOrInsideBundle() async throws {
    let tamperedJSON = Data(
      """
      {
        "id": "sched:smart_care_silent_scan",
        "kind": "smart_care_silent_scan",
        "enabled": true,
        "frequency": "daily",
        "preferredHour": 99,
        "readOnlyEnforced": false
      }
      """.utf8
    )
    let decoded = try JSONDecoder().decode(ScheduledTaskRule.self, from: tamperedJSON)
    #expect(decoded.readOnlyEnforced)
    #expect(decoded.preferredHour == 23)

    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-daemon-bundle-sec-\(UUID().uuidString)", isDirectory: true)
    let trashedApp = tempRoot.appendingPathComponent("Demo.app", isDirectory: true)
    let insideBundle = trashedApp.appendingPathComponent("Contents/Info.plist")
    try FileManager.default.createDirectory(
      at: insideBundle.deletingLastPathComponent(),
      withIntermediateDirectories: true
    )
    try Data("plist".utf8).write(to: insideBundle)
    let appBinaryDummy = tempRoot.appendingPathComponent("FakeBinary.app")
    try Data("bin".utf8).write(to: appBinaryDummy)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:bundle-sec",
      appName: "Demo",
      bundleID: "com.test.demo",
      trashedAppPath: trashedApp.path,
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:inside",
          path: insideBundle.path,
          displayName: "Info.plist",
          sizeBytes: 5,
          confidence: .exact,
          category: .preferences,
          reason: "tampered inside bundle",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
        AssociatedArtifact(
          id: "art:binary",
          path: appBinaryDummy.path,
          displayName: "FakeBinary.app",
          sizeBytes: 3,
          confidence: .exact,
          category: .appBinary,
          reason: "tampered app binary",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        ),
      ],
      totalLeftoverBytes: 8,
      detectedAtEpochSecs: 1_770_701_000
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(offers: [offer])
    let counter = AtomicTrashCounter()
    let coordinator = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { _ in
        counter.increment()
        return nil
      }, mutationBus: WorkspaceMutationBus()
    )
    await coordinator.refreshState()

    let outcome = await coordinator.cleanTrashAppLeftovers(
      offer: offer,
      selectedArtifactIDs: ["art:inside", "art:binary"]
    )
    #expect(outcome.removedCount == 0)
    #expect(counter.value() == 0)
    #expect(FileManager.default.fileExists(atPath: insideBundle.path))
    #expect(FileManager.default.fileExists(atPath: appBinaryDummy.path))
    #expect(coordinator.trashLeftoverOffers.count == 1)
  }
}
