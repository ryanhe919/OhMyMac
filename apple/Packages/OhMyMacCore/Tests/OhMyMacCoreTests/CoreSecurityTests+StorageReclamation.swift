// 验证跨 UniFFI 边界的全卷废纸篓清倒路径护栏、tmutil 命令注入拦截及不可逆动作元数据契约。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreSecurityTests {
  /// 验证跨 UniFFI 调用清倒废纸篓时严格拦截任意目录、路径穿越与指向外部的符号链接。
  @Test("UniFFI emptyTrashVolume strictly blocks arbitrary paths, traversal, and external symlinks")
  func uniffiEmptyTrashVolumeRejectsUnsafeTargets() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let fm = FileManager.default
    let home = fm.homeDirectoryForCurrentUser.path
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-trash-\(UUID().uuidString)", isDirectory: true)
    let victimDir = sandbox.appendingPathComponent("victim", isDirectory: true)
    let canary = victimDir.appendingPathComponent("keep.txt")
    try fm.createDirectory(at: victimDir, withIntermediateDirectories: true)
    try Data("intact".utf8).write(to: canary)
    let symlinkToVictim = sandbox.appendingPathComponent("fake-trash-link")
    try fm.createSymbolicLink(atPath: symlinkToVictim.path, withDestinationPath: victimDir.path)
    defer { try? fm.removeItem(at: sandbox) }

    let blockedTargets = [
      "",
      "   ",
      "/",
      "/System",
      "/etc",
      "\(home)/Desktop",
      "\(home)/.Trash/../Desktop",
      "/Volumes/External/.Trashes/0",
      victimDir.path,
      symlinkToVictim.path,
    ]

    for (idx, target) in blockedTargets.enumerated() {
      let req = CleanupActionRequest(
        itemID: "sec-trash-\(idx)",
        action: .emptyTrashVolume,
        resourceID: target,
        targetPath: target
      )
      let outcome = await engine.executeCleanupAction(req)
      #expect(!outcome.succeeded, "Expected EmptyTrashVolume rejection for \(target)")
      #expect(outcome.reclaimedBytes == 0)
      #expect(!outcome.message.isEmpty)
    }

    #expect(fm.fileExists(atPath: canary.path))
  }

  /// 验证跨 UniFFI 调用 Time Machine 快照清理时严格拦截各类命令与参数注入载荷。
  @Test("UniFFI timeMachineThinSnapshots strictly blocks command and flag injection payloads")
  func uniffiTimeMachineRejectsCommandInjection() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let maliciousPayloads = [
      "",
      "   ",
      "--flag",
      "tm:delete:",
      "tm:delete:2026-01-01-000000; rm -rf /",
      "tm:delete:$(whoami)",
      "tm:delete:--flag",
      "tm:delete:../..",
      "tm:delete:2026-01-01-000000\0evil",
      "tm:thin:default; rm -rf /",
    ]

    for (idx, payload) in maliciousPayloads.enumerated() {
      let req = CleanupActionRequest(
        itemID: "sec-tm-\(idx)",
        action: .timeMachineThinSnapshots,
        resourceID: payload,
        targetPath: "timemachine://snapshot/malicious"
      )
      let outcome = await engine.executeCleanupAction(req)
      #expect(!outcome.succeeded, "Expected TimeMachine rejection for \(payload)")
      #expect(outcome.reclaimedBytes == 0)
      #expect(!outcome.message.isEmpty)
    }
  }

  /// 验证新增不可逆系统清理动作的模型标志与中英文展示文案完整对齐。
  @Test("New irreversible cleanup actions expose strict confirmation flags and bilingual titles")
  func newDestructiveActionKindsExposeSafetyFlagsAndCopy() {
    let actions: [CleanupActionKind] = [.emptyTrashVolume, .timeMachineThinSnapshots]
    for action in actions {
      #expect(action.isIrreversibleCLI)
      #expect(action.requiresIrreversibleConfirmation)
      #expect(action.isDestructiveSystemAction)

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
  }
}
