// 验证 Swift 经由 UniFFI 调用真实 Rust 文件粉碎引擎完成预检、未确认拒绝、uchg 解锁粉碎与活动落盘闭环。

import Darwin
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证真实 RustOhMyMacEngine 在隔离临时目录完成安全预检、未确认拒绝、uchg 自动解锁粉碎与历史落盘。
  @Test(
    "UniFFI Shredder E2E inspects, blocks symlinks, refuses unconfirmed, unlocks uchg, and logs activity"
  )
  func uniffiShredderInspectConfirmUnlockAndActivityRoundTrip() async throws {
    let fm = FileManager.default
    let rawSandbox = fm.temporaryDirectory
      .appendingPathComponent("omm-e2e-shredder-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: rawSandbox, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: rawSandbox) }

    let canonicalPath: String = rawSandbox.path.withCString { cPath in
      guard let resolved = Darwin.realpath(cPath, nil) else {
        return rawSandbox.path
      }
      defer { free(resolved) }
      return String(cString: resolved)
    }
    let sandboxURL = URL(fileURLWithPath: canonicalPath, isDirectory: true)

    let plainFile = sandboxURL.appendingPathComponent("secret_notes.txt")
    let lockedFile = sandboxURL.appendingPathComponent("finder_locked.bin")
    let evilSymlink = sandboxURL.appendingPathComponent("escape_hosts")

    try Data(repeating: 0x3A, count: 16_384).write(to: plainFile)
    try Data(repeating: 0x7E, count: 8_192).write(to: lockedFile)
    try fm.createSymbolicLink(
      atPath: evilSymlink.path,
      withDestinationPath: "/etc/hosts"
    )

    let lockResult: Int32 = lockedFile.path.withCString { cPath in
      Darwin.chflags(cPath, UInt32(UF_IMMUTABLE))
    }
    #expect(lockResult == 0)

    let engine = try RustOhMyMacEngine(inMemory: true)
    let plan = try await engine.inspectShredTargets(paths: [
      plainFile.path,
      lockedFile.path,
      evilSymlink.path,
    ])
    #expect(plan.allowedCount == 2)
    #expect(plan.blockedCount == 1)
    #expect(plan.totalAllowedBytes == 24_576)
    #expect(plan.apfsCowNotice.contains("APFS"))
    let lockedInspection = try #require(plan.targets.first { $0.path == lockedFile.path })
    #expect(lockedInspection.isUserImmutable)
    #expect(lockedInspection.isAllowed)
    let symlinkInspection = try #require(plan.targets.first { $0.path == evilSymlink.path })
    #expect(!symlinkInspection.isAllowed)

    var unconfirmedRejected = false
    do {
      _ = try await engine.executeShredTargets(
        paths: [plainFile.path],
        mode: .singlePassRandom,
        confirmedIrreversible: false,
        operationID: "swift-e2e-shred-refused",
        onProgress: nil
      )
    } catch OhMyMacEngineError.invalidArgument {
      unconfirmedRejected = true
    }
    #expect(unconfirmedRejected)
    #expect(fm.fileExists(atPath: plainFile.path))

    let progressEvents = Mutex<[ScanProgressEvent]>([])
    let report = try await engine.executeShredTargets(
      paths: [plainFile.path, lockedFile.path],
      mode: .threePassRandom,
      confirmedIrreversible: true,
      operationID: "swift-e2e-shred-exec"
    ) { event in
      progressEvents.withLock { $0.append(event) }
    }
    #expect(!report.dryRun)
    #expect(report.mode == .threePassRandom)
    #expect(report.shreddedCount == 2)
    #expect(report.failedCount == 0)
    #expect(report.totalShreddedBytes == 24_576)
    #expect(!progressEvents.withLock { $0 }.isEmpty)
    #expect(!fm.fileExists(atPath: plainFile.path))
    #expect(!fm.fileExists(atPath: lockedFile.path))
    let lockedOutcome = try #require(report.outcomes.first { $0.path == lockedFile.path })
    #expect(lockedOutcome.unlockedImmutable)

    let activities = try engine.listActivities(limit: 10, module: .spaceLens)
    #expect(activities.count == 1)
    #expect(activities.first?.action == "shred_files")
    #expect(activities.first?.status == .succeeded)
    #expect(activities.first?.reclaimedBytes == 24_576)
  }
}
