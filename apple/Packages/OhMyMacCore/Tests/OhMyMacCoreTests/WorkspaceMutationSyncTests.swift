// 验证跨模块变更总线、规范路径匹配器及文件已不存在三态移入废纸篓契约。

import Foundation
import Testing

@testable import OhMyMacCore

/// 验证跨模块路径标准化、父子目录包含匹配与文件不存在语义识别的单元测试套件。
@Suite("WorkspaceMutationSyncTests")
struct WorkspaceMutationSyncTests {
  /// 验证路径标准化会移除末尾斜杠并收敛 `/private/var` 与 `/private/tmp` 前缀差异。
  @Test("WorkspacePathMatcher normalizes /private prefixes and matches descendants")
  func pathMatcherNormalizesAndMatchesDescendants() {
    #expect(WorkspacePathMatcher.normalize("/private/tmp/a/b/") == "/tmp/a/b")
    #expect(WorkspacePathMatcher.normalize("/private/var/folders/x/") == "/var/folders/x")
    #expect(WorkspacePathMatcher.normalize("relative/path") == "")

    let removed = WorkspacePathMatcher.normalizeSet([
      "/Users/tester/Library/Caches/Google/Chrome/"
    ])
    #expect(
      WorkspacePathMatcher.matches(
        "/Users/tester/Library/Caches/Google/Chrome/Default/Cache",
        against: removed
      )
    )
    #expect(
      !WorkspacePathMatcher.matches(
        "/Users/tester/Library/Caches/Google/ChromeBeta",
        against: removed
      )
    )
  }

  /// 验证针对磁盘上已不存在文件执行安全移入废纸篓返回 `.alreadyGone` 且不抛出错误。
  @Test("moveToTrashReconcilingMissing classifies missing file as alreadyGone")
  func moveToTrashReconcilingMissingReturnsAlreadyGone() throws {
    let engine = MockOhMyMacEngine()
    let missingPath = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-missing-test-\(UUID().uuidString).tmp").path
    let outcome = try MacOSHostServices.moveToTrashReconcilingMissing(
      path: missingPath,
      validatedBy: engine
    )
    #expect(outcome == .alreadyGone)
  }

  /// 验证 `isFileNotFoundError` 准确识别 Cocoa、POSIX ENOENT 与 Rust 引擎文件缺失错误。
  @Test("isFileNotFoundError detects Cocoa, POSIX ENOENT, and engine missing messages")
  func detectsMissingFileErrorsAcrossDomains() {
    let cocoaErr = NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    let readMissingErr = NSError(domain: NSCocoaErrorDomain, code: NSFileReadNoSuchFileError)
    let posixErr = NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
    let permErr = NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))
    let engineMissing = OhMyMacEngineError.invalidArgument("威胁文件已不存在或已被移除")

    #expect(MacOSHostServices.isFileNotFoundError(cocoaErr))
    #expect(MacOSHostServices.isFileNotFoundError(readMissingErr))
    #expect(MacOSHostServices.isFileNotFoundError(posixErr))
    #expect(MacOSHostServices.isFileNotFoundError(engineMissing))
    #expect(!MacOSHostServices.isFileNotFoundError(permErr))
  }

  /// 验证主线程变更总线同步广播事件并在宿主释放后自动回收订阅。
  @Test("WorkspaceMutationBus delivers events synchronously and prunes released observers")
  @MainActor
  func mutationBusSyncDeliveryAndCleanup() {
    let bus = WorkspaceMutationBus()
    var received: [WorkspaceMutationEvent] = []
    var owner: NSObject? = NSObject()
    if let strongOwner = owner {
      bus.subscribe(owner: strongOwner) { event in
        received.append(event)
      }
    }

    bus.publish(
      .filesRemoved(
        source: .smartCare,
        itemIDs: ["item-1"],
        paths: ["/tmp/demo"],
        movedToTrash: true
      )
    )
    #expect(received.count == 1)

    owner = nil
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(received.count == 1)
  }
}
