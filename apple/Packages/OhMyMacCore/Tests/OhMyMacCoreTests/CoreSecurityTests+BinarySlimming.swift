// 验证跨 UniFFI 边界的应用语言包与通用二进制瘦身安全护栏、默认关闭策略与动作模型契约。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreSecurityTests {
  /// 验证默认清理配置关闭应用瘦身扫描且新动作具备完整的不可逆确认标志与中英文案。
  @Test("Binary slimming defaults OFF and exposes strict confirmation flags and bilingual titles")
  func binarySlimmingConfigDefaultsAndActionMetadata() {
    let defaultConfig = CleanupConfig()
    #expect(!defaultConfig.enableBinarySlimming)
    #expect(defaultConfig.preservedLanguages.isEmpty)

    let actions: [CleanupActionKind] = [.removeAppLanguages, .thinUniversalBinary]
    for action in actions {
      #expect(action.isExecutable)
      #expect(action.isIrreversibleCLI)
      #expect(action.requiresIrreversibleConfirmation)
      #expect(action.isDestructiveSystemAction)
      #expect(action.isBinarySlimmingAction)

      let zhTitle = LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
        action.displayName
      }
      let enTitle = LocalizationStore.shared.withTemporaryLanguage(.english) {
        action.displayName
      }
      #expect(!zhTitle.isEmpty)
      #expect(!enTitle.isEmpty)
      #expect(zhTitle != enTitle)
    }

    #expect(!CleanupActionKind.advisoryOnly.isExecutable)
  }

  /// 验证跨 UniFFI 执行语言包裁剪与通用二进制瘦身时严格拒绝系统应用、路径穿越、符号链接与命令注入。
  @Test("UniFFI binary slimming actions strictly reject protected apps, traversal, and injection")
  func uniffiBinarySlimmingRejectsUnsafePayloads() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let fm = FileManager.default
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-slim-\(UUID().uuidString)", isDirectory: true)
    let masApp = sandbox.appendingPathComponent("StoreDemo.app", isDirectory: true)
    let masReceipt = masApp.appendingPathComponent("Contents/_MASReceipt", isDirectory: true)
    let frDir = masApp.appendingPathComponent("Contents/Resources/fr.lproj", isDirectory: true)
    try fm.createDirectory(at: masReceipt, withIntermediateDirectories: true)
    try fm.createDirectory(at: frDir, withIntermediateDirectories: true)
    try Data("receipt".utf8).write(to: masReceipt.appendingPathComponent("receipt"))
    try Data("bonjour".utf8).write(to: frDir.appendingPathComponent("Main.strings"))
    defer { try? fm.removeItem(at: sandbox) }

    let blockedRequests: [CleanupActionRequest] = [
      CleanupActionRequest(
        itemID: "sec-slim-1",
        action: .removeAppLanguages,
        resourceID: "lproj:fr.lproj",
        targetPath: "/System/Applications/Safari.app"
      ),
      CleanupActionRequest(
        itemID: "sec-slim-2",
        action: .removeAppLanguages,
        resourceID: "lproj:fr.lproj",
        targetPath: masApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-3",
        action: .removeAppLanguages,
        resourceID: "lproj:../../etc",
        targetPath: masApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-4",
        action: .removeAppLanguages,
        resourceID: "lproj:Base.lproj",
        targetPath: masApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-5",
        action: .removeAppLanguages,
        resourceID: "lproj:fr.lproj; touch \(sandbox.path)/canary",
        targetPath: masApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-6",
        action: .thinUniversalBinary,
        resourceID: "thin:arm64:../../etc/passwd",
        targetPath: masApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-7",
        action: .thinUniversalBinary,
        resourceID: "thin:arm64:Contents/MacOS/App; touch \(sandbox.path)/canary",
        targetPath: masApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-8",
        action: .thinUniversalBinary,
        resourceID: "thin:x86_64:Contents/MacOS/Safari",
        targetPath: "/System/Applications/Safari.app"
      ),
    ]

    for request in blockedRequests {
      let outcome = await engine.executeCleanupAction(request)
      #expect(!outcome.succeeded, "Expected rejection for \(request.itemID)")
      #expect(outcome.reclaimedBytes == 0)
      #expect(!outcome.message.isEmpty)
    }

    #expect(fm.fileExists(atPath: frDir.appendingPathComponent("Main.strings").path))
    #expect(!fm.fileExists(atPath: sandbox.appendingPathComponent("canary").path))
  }
}
