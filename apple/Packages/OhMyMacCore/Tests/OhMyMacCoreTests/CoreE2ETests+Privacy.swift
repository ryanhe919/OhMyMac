// 验证 Swift 经由 UniFFI 调用真实 Rust 隐私清理引擎完成白名单 CRUD、只读扫描、dry-run 与预取消闭环。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证真实 RustOhMyMacEngine 的 Cookie 白名单持久化增删查、非法域名拒绝与隐私扫描预演闭环。
  @Test(
    "UniFFI Privacy E2E persists Cookie whitelist, rejects invalid domains, and runs scan/dry-run")
  func uniffiPrivacyWhitelistScanDryRunAndCancelRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let initialList = try engine.listCookieWhitelist()
    #expect(initialList.isEmpty)

    let afterGithub = try engine.addCookieWhitelistDomain("  .GitHub.COM ")
    #expect(afterGithub == ["github.com"])

    let afterGoogle = try engine.addCookieWhitelistDomain("google.com")
    #expect(afterGoogle == ["github.com", "google.com"])

    var invalidRejected = false
    do {
      _ = try engine.addCookieWhitelistDomain("*.evil.com")
    } catch OhMyMacEngineError.invalidArgument {
      invalidRejected = true
    }
    #expect(invalidRejected)

    var sqlRejected = false
    do {
      _ = try engine.addCookieWhitelistDomain("github.com; DROP TABLE cookies")
    } catch OhMyMacEngineError.invalidArgument {
      sqlRejected = true
    }
    #expect(sqlRejected)

    let afterRemove = try engine.removeCookieWhitelistDomain(".GITHUB.com")
    #expect(afterRemove == ["google.com"])
    #expect(try engine.listCookieWhitelist() == ["google.com"])

    let scanReport = try await engine.scanPrivacyTraces(operationID: "swift-e2e-privacy-scan")
    #expect(scanReport.cookieWhitelist == ["google.com"])

    var emptyIDsRejected = false
    do {
      _ = try await engine.cleanPrivacyTraces(
        findingIDs: [],
        dryRun: true,
        operationID: "swift-e2e-privacy-empty"
      )
    } catch OhMyMacEngineError.invalidArgument {
      emptyIDsRejected = true
    }
    #expect(emptyIDsRejected)

    let dryReport = try await engine.cleanPrivacyTraces(
      findingIDs: ["privacy:nonexistent:id"],
      dryRun: true,
      operationID: "swift-e2e-privacy-dry"
    )
    #expect(dryReport.dryRun)
    #expect(dryReport.failedCount == 1)

    let cancelOp = "swift-e2e-privacy-precancel"
    _ = engine.cancelOperation(operationID: cancelOp)
    var cancelledFailed = false
    do {
      _ = try await engine.scanPrivacyTraces(operationID: cancelOp)
    } catch {
      cancelledFailed = true
    }
    #expect(cancelledFailed)
  }
}
