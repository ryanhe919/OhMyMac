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

  /// 验证跨 UniFFI 对非 MAS 可重签测试应用注入路径穿越、基础语言删除与 Shell 元字符均被拦截。
  @Test(
    "UniFFI binary slimming actions reject traversal, base languages, and injection on non-MAS apps"
  )
  func uniffiBinarySlimmingRejectsUnsafePayloads() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let fm = FileManager.default
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-slim-\(UUID().uuidString)", isDirectory: true)
    let resignableApp = try createUnsignedFixtureApp(in: sandbox, name: "UnsignedDemo")
    let masApp = try createUnsignedFixtureApp(in: sandbox, name: "StoreDemo")
    let masReceiptDir = masApp.appendingPathComponent("Contents/_MASReceipt", isDirectory: true)
    try fm.createDirectory(at: masReceiptDir, withIntermediateDirectories: true)
    try Data("receipt".utf8).write(to: masReceiptDir.appendingPathComponent("receipt"))
    defer { try? fm.removeItem(at: sandbox) }

    let protectedRequests: [CleanupActionRequest] = [
      CleanupActionRequest(
        itemID: "sec-slim-sys",
        action: .removeAppLanguages,
        resourceID: "lproj:fr.lproj",
        targetPath: "/System/Applications/Safari.app"
      ),
      CleanupActionRequest(
        itemID: "sec-slim-mas",
        action: .removeAppLanguages,
        resourceID: "lproj:fr.lproj",
        targetPath: masApp.path
      ),
    ]
    for request in protectedRequests {
      let outcome = await engine.executeCleanupAction(request)
      #expect(!outcome.succeeded, "Expected protected refusal for \(request.itemID)")
      #expect(outcome.reclaimedBytes == 0)
    }

    let parserGuardRequests: [CleanupActionRequest] = [
      CleanupActionRequest(
        itemID: "sec-slim-traversal-lproj",
        action: .removeAppLanguages,
        resourceID: "lproj:../../etc",
        targetPath: resignableApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-base-lproj",
        action: .removeAppLanguages,
        resourceID: "lproj:Base.lproj",
        targetPath: resignableApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-zh-lproj",
        action: .removeAppLanguages,
        resourceID: "lproj:zh.lproj",
        targetPath: resignableApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-shell-lproj",
        action: .removeAppLanguages,
        resourceID: "lproj:fr.lproj; touch \(sandbox.path)/canary",
        targetPath: resignableApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-traversal-thin",
        action: .thinUniversalBinary,
        resourceID: "thin:arm64:../../etc/passwd",
        targetPath: resignableApp.path
      ),
      CleanupActionRequest(
        itemID: "sec-slim-shell-thin",
        action: .thinUniversalBinary,
        resourceID: "thin:arm64:Contents/MacOS/UnsignedDemo; touch \(sandbox.path)/canary",
        targetPath: resignableApp.path
      ),
    ]

    for request in parserGuardRequests {
      let outcome = await engine.executeCleanupAction(request)
      #expect(!outcome.succeeded, "Expected rejection for \(request.itemID)")
      #expect(outcome.reclaimedBytes == 0)
      #expect(!outcome.message.contains("_MASReceipt"))
      #expect(!outcome.message.isEmpty)
    }

    #expect(
      fm.fileExists(
        atPath: resignableApp.appendingPathComponent("Contents/Resources/fr.lproj/Main.strings")
          .path
      )
    )
    #expect(!fm.fileExists(atPath: sandbox.appendingPathComponent("canary").path))
  }

  /// 在隔离临时目录中创建不含 App Store 收据的未签名测试应用包。
  private func createUnsignedFixtureApp(in sandbox: URL, name: String) throws -> URL {
    let fm = FileManager.default
    let app = sandbox.appendingPathComponent("\(name).app", isDirectory: true)
    let macos = app.appendingPathComponent("Contents/MacOS", isDirectory: true)
    let baseDir = app.appendingPathComponent("Contents/Resources/Base.lproj", isDirectory: true)
    let zhDir = app.appendingPathComponent("Contents/Resources/zh.lproj", isDirectory: true)
    let frDir = app.appendingPathComponent("Contents/Resources/fr.lproj", isDirectory: true)
    try fm.createDirectory(at: macos, withIntermediateDirectories: true)
    try fm.createDirectory(at: baseDir, withIntermediateDirectories: true)
    try fm.createDirectory(at: zhDir, withIntermediateDirectories: true)
    try fm.createDirectory(at: frDir, withIntermediateDirectories: true)
    let plist = """
      <?xml version="1.0" encoding="UTF-8"?>
      <plist version="1.0"><dict>
        <key>CFBundleIdentifier</key><string>com.example.\(name.lowercased())</string>
        <key>CFBundleName</key><string>\(name)</string>
        <key>CFBundleExecutable</key><string>\(name)</string>
      </dict></plist>
      """
    try Data(plist.utf8).write(to: app.appendingPathComponent("Contents/Info.plist"))
    try Data("#!/bin/sh\nexit 0\n".utf8).write(to: macos.appendingPathComponent(name))
    try Data("base".utf8).write(to: baseDir.appendingPathComponent("Main.strings"))
    try Data("zh".utf8).write(to: zhDir.appendingPathComponent("Main.strings"))
    try Data("bonjour".utf8).write(to: frDir.appendingPathComponent("Main.strings"))
    return app
  }
}
