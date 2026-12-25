// 验证 Swift 经由 UniFFI 调用真实 Rust 云盘扫描引擎完成过滤扫描与预取消闭环。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证真实 RustOhMyMacEngine 的云盘只读扫描、提供方过滤与预取消编号立即中断闭环。
  @Test("UniFFI Cloud E2E runs metadata-only scan with provider filter and pre-cancellation")
  func uniffiCloudScanAndPrecancelRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let cancelOp = "swift-e2e-cloud-precancel"
    _ = engine.cancelOperation(operationID: cancelOp)
    var cancelledFailed = false
    do {
      _ = try await engine.scanCloudStorage(CloudScanRequest(), operationID: cancelOp)
    } catch {
      cancelledFailed = true
    }
    #expect(cancelledFailed)

    let filteredRequest = CloudScanRequest(
      providerFilter: .otherFileProvider,
      minSizeBytes: 0,
      minAgeDays: 0,
      includeDataless: true,
      maxItems: 100
    )
    let report = try await engine.scanCloudStorage(
      filteredRequest,
      operationID: "swift-e2e-cloud-scan"
    )
    #expect(report.providers.allSatisfy { $0.provider == .otherFileProvider })
    #expect(report.items.allSatisfy { $0.provider == .otherFileProvider })
  }
}
