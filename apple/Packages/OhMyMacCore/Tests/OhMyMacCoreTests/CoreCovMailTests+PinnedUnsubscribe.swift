// 使用本地 127.0.0.1 回环服务器验证 IP 钉扎退订传输与 MailUnsubscribeClient 全部正负边界。

import Foundation
import Network
import Testing

@testable import OhMyMacCore

/// 面向退订传输测试的简单可控错误类型。
private struct UnsubStubFailure: LocalizedError {
  let text: String

  var errorDescription: String? { text }
}

/// 线程安全计数器，用于验证多 IP 回退与重试次数。
private final class LockedHitCounter: @unchecked Sendable {
  private let lock = NSLock()
  private var value = 0

  /// 原子递增并返回递增后的新计数值。
  func incrementAndGet() -> Int {
    lock.withLock {
      value += 1
      return value
    }
  }

  /// 读取当前累计计数值。
  func current() -> Int {
    lock.withLock { value }
  }
}

/// 覆盖 PinnedIPHTTPSPostTransport 与 MailUnsubscribeClient 完整路径的测试套件。
@Suite("CoreCov: Mail Pinned Unsubscribe Transport & Client", .serialized)
struct CoreCovMailPinnedUnsubscribeTests {
  /// 验证 IP 钉扎退订传输的多 IP 故障转移、分片响应、3xx 立即拦截与超限响应截断。
  @Test("PinnedIPHTTPSPostTransport handles loopback failover, 3xx immediate block, and overflow")
  func pinnedHTTPSPostLoopbackSuccessAndGuards() async throws {
    let attempts = LockedHitCounter()
    let failoverServer = try await LocalLoopbackTCPServer { conn, _ in
      let idx = attempts.incrementAndGet()
      conn.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { _, _, _, _ in
        if idx == 1 {
          conn.cancel()
          return
        }
        let part1 = Data("HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n".utf8)
        let part2 = Data("ok".utf8)
        conn.send(
          content: part1,
          completion: .contentProcessed { _ in
            conn.send(content: part2, completion: .contentProcessed { _ in conn.cancel() })
          })
      }
    }
    defer { failoverServer.stop() }

    let url = try #require(URL(string: "https://unsub.example.com:\(failoverServer.port)"))
    let status = try await PinnedIPHTTPSPostTransport.sendOneClickPost(
      PinnedIPHTTPSPostTransport.Request(
        url: url,
        host: "unsub.example.com",
        resolvedIPs: ["127.0.0.1", "127.0.0.1"],
        body: Data(MailUnsubscribeClient.oneClickPostBody.utf8),
        userAgent: "OhMyMac-Test/1.0",
        timeoutSeconds: 3,
        maxResponseBytes: 1_024
      ),
      parametersFactory: { _ in .tcp }
    )
    #expect(status == 202 && attempts.current() == 2)

    let redirectHits = LockedHitCounter()
    let redirectServer = try await LocalLoopbackTCPServer { conn, _ in
      _ = redirectHits.incrementAndGet()
      conn.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { _, _, _, _ in
        let resp = Data("HTTP/1.1 301 Moved Permanently\r\n\r\n".utf8)
        conn.send(content: resp, completion: .contentProcessed { _ in conn.cancel() })
      }
    }
    defer { redirectServer.stop() }
    let redirectURL = try #require(
      URL(string: "https://unsub.example.com:\(redirectServer.port)/one-click")
    )
    await #expect(throws: MailCleanupError.redirectBlocked("HTTP 301")) {
      _ = try await PinnedIPHTTPSPostTransport.sendOneClickPost(
        PinnedIPHTTPSPostTransport.Request(
          url: redirectURL, host: "unsub.example.com", resolvedIPs: ["127.0.0.1", "127.0.0.1"],
          body: Data("List-Unsubscribe=One-Click".utf8), userAgent: "OhMyMac-Test/1.0",
          timeoutSeconds: 3, maxResponseBytes: 1_024
        ),
        parametersFactory: { _ in .tcp }
      )
    }
    #expect(redirectHits.current() == 1)

    let bigServer = try await LocalLoopbackTCPServer { conn, _ in
      conn.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { _, _, _, _ in
        let resp = Data("HTTP/1.1 200 OK\r\n\r\n".utf8) + Data(repeating: 0x41, count: 70_000)
        conn.send(content: resp, completion: .contentProcessed { _ in conn.cancel() })
      }
    }
    defer { bigServer.stop() }
    let bigURL = try #require(URL(string: "https://unsub.example.com:\(bigServer.port)/big"))
    await #expect(throws: MailCleanupError.responseTooLarge(1_024)) {
      _ = try await PinnedIPHTTPSPostTransport.sendOneClickPost(
        PinnedIPHTTPSPostTransport.Request(
          url: bigURL, host: "unsub.example.com", resolvedIPs: ["127.0.0.1"],
          body: Data("List-Unsubscribe=One-Click".utf8), userAgent: "OhMyMac-Test/1.0",
          timeoutSeconds: 3, maxResponseBytes: 1_024
        ),
        parametersFactory: { _ in .tcp }
      )
    }
  }

  /// 验证 IP 钉扎退订传输的读超时、任务取消、真实 TLS 握手失败、空 IP 与 HTTP 报文/响应解析边界。
  @Test(
    "PinnedIPHTTPSPostTransport covers timeout, cancel, TLS failure, empty IPs, and parser errors")
  func pinnedHTTPSPostTimeoutTLSAndParserErrors() async throws {
    let silentServer = try await LocalLoopbackTCPServer { _, _ in }
    defer { silentServer.stop() }
    let silentURL = try #require(URL(string: "https://unsub.example.com:\(silentServer.port)/slow"))
    await #expect(throws: MailCleanupError.self) {
      _ = try await PinnedIPHTTPSPostTransport.sendOneClickPost(
        PinnedIPHTTPSPostTransport.Request(
          url: silentURL, host: "unsub.example.com", resolvedIPs: ["127.0.0.1"],
          body: Data("List-Unsubscribe=One-Click".utf8), userAgent: "OhMyMac-Test/1.0",
          timeoutSeconds: 1, maxResponseBytes: 1_024
        ),
        parametersFactory: { _ in .tcp }
      )
    }

    let cancelTask = Task {
      try await PinnedIPHTTPSPostTransport.sendOneClickPost(
        PinnedIPHTTPSPostTransport.Request(
          url: silentURL, host: "unsub.example.com", resolvedIPs: ["127.0.0.1"],
          body: Data("List-Unsubscribe=One-Click".utf8), userAgent: "OhMyMac-Test/1.0",
          timeoutSeconds: 10, maxResponseBytes: 1_024
        ),
        parametersFactory: { _ in .tcp }
      )
    }
    try await Task.sleep(for: .milliseconds(80))
    cancelTask.cancel()
    await #expect(throws: (any Error).self) { _ = try await cancelTask.value }

    let garbageTLSServer = try await LocalLoopbackTCPServer { conn, _ in
      conn.send(
        content: Data("PLAINTEXT\r\n".utf8),
        completion: .contentProcessed { _ in conn.cancel() }
      )
    }
    defer { garbageTLSServer.stop() }
    let tlsURL = try #require(URL(string: "https://unsub.example.com:\(garbageTLSServer.port)/tls"))
    await #expect(throws: MailCleanupError.self) {
      _ = try await PinnedIPHTTPSPostTransport.sendOneClickPost(
        PinnedIPHTTPSPostTransport.Request(
          url: tlsURL, host: "unsub.example.com", resolvedIPs: ["127.0.0.1"],
          body: Data("List-Unsubscribe=One-Click".utf8), userAgent: "OhMyMac-Test/1.0",
          timeoutSeconds: 2, maxResponseBytes: 1_024
        )
      )
    }

    await #expect(throws: MailCleanupError.self) {
      _ = try await PinnedIPHTTPSPostTransport.sendOneClickPost(
        PinnedIPHTTPSPostTransport.Request(
          url: tlsURL, host: "unsub.example.com", resolvedIPs: [],
          body: Data(), userAgent: "UA", timeoutSeconds: 1, maxResponseBytes: 512
        )
      )
    }
    #expect(throws: MailCleanupError.self) {
      _ = try PinnedIPHTTPSPostTransport.parseHTTPResponse(
        Data("incomplete".utf8), maxResponseBytes: 100)
    }
    #expect(throws: MailCleanupError.responseTooLarge(100)) {
      _ = try PinnedIPHTTPSPostTransport.parseHTTPResponse(
        Data(repeating: 0x41, count: 66_000), maxResponseBytes: 100
      )
    }
    #expect(throws: MailCleanupError.responseTooLarge(100)) {
      _ = try PinnedIPHTTPSPostTransport.parseHTTPResponse(
        Data(repeating: 0x41, count: 66_000) + Data("\r\n\r\n".utf8), maxResponseBytes: 100
      )
    }
    #expect(throws: MailCleanupError.self) {
      _ = try PinnedIPHTTPSPostTransport.parseHTTPResponse(
        Data("HTTP/2 200 OK\r\n\r\n".utf8), maxResponseBytes: 100
      )
    }
    #expect(throws: MailCleanupError.self) {
      _ = try PinnedIPHTTPSPostTransport.buildHTTPPostRequest(
        url: tlsURL, host: "unsub.example.com", body: Data(), userAgent: "bad\r\nua"
      )
    }
  }

  /// 验证 MailUnsubscribeClient 的非一键拒绝、URL 校验失败与默认钉扎路径全分支。
  @Test("MailUnsubscribeClient covers non-one-click, URL guard, and pinned sender branches")
  func mailUnsubscribeClientPinnedPaths() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let validTarget = MailUnsubscribeTarget(
      httpsURL: "https://unsub.example.com/rfc8058",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )

    let okClient = MailUnsubscribeClient(
      engine: engine, dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      pinnedPostSender: { _ in 200 }
    )
    await #expect(throws: MailCleanupError.unsubscribeNotOneClick) {
      _ = try await okClient.executeOneClickUnsubscribe(
        senderEmail: "a@example.com",
        target: MailUnsubscribeTarget(
          httpsURL: "https://unsub.example.com/u", supportsRFC8058OneClick: false)
      )
    }
    await #expect(throws: MailCleanupError.self) {
      _ = try await okClient.executeOneClickUnsubscribe(
        senderEmail: "a@example.com",
        target: MailUnsubscribeTarget(httpsURL: "http://127.0.0.1/u", supportsRFC8058OneClick: true)
      )
    }
    let okPinned = try await okClient.executeOneClickUnsubscribe(
      senderEmail: "a@example.com", target: validTarget
    )
    #expect(okPinned.succeeded && okPinned.httpStatusCode == 200)

    let httpFailPinned = MailUnsubscribeClient(
      engine: engine, dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      pinnedPostSender: { _ in 503 }
    )
    await #expect(throws: MailCleanupError.unsubscribeHTTPFailed(503)) {
      _ = try await httpFailPinned.executeOneClickUnsubscribe(
        senderEmail: "a@example.com", target: validTarget
      )
    }

    let mailErrPinned = MailUnsubscribeClient(
      engine: engine, dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      pinnedPostSender: { _ in throw MailCleanupError.redirectBlocked("302") }
    )
    await #expect(throws: MailCleanupError.redirectBlocked("302")) {
      _ = try await mailErrPinned.executeOneClickUnsubscribe(
        senderEmail: "a@example.com", target: validTarget
      )
    }

    let genericErrPinned = MailUnsubscribeClient(
      engine: engine, dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      pinnedPostSender: { _ in
        throw UnsubStubFailure(text: "Bearer ya29.SuperSecretToken999 failed")
      }
    )
    do {
      _ = try await genericErrPinned.executeOneClickUnsubscribe(
        senderEmail: "a@example.com", target: validTarget
      )
      Issue.record("Expected failure")
    } catch let err as MailCleanupError {
      #expect(!err.description.contains("SuperSecretToken999"))
    }
  }

  /// 验证 MailUnsubscribeClient 在自定义传输层抛出网络异常与未脱敏通用错误时的精确映射。
  @Test("MailUnsubscribeClient maps custom transport RemoteCloudError and redacts generic errors")
  func mailUnsubscribeClientCustomTransportPaths() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let validTarget = MailUnsubscribeTarget(
      httpsURL: "https://unsub.example.com/rfc8058",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )

    let customNetErrClient = MailUnsubscribeClient(
      engine: engine,
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      transport: HardeningStubTransport { _ in throw RemoteCloudError.networkFailure("offline") }
    )
    await #expect(throws: MailCleanupError.self) {
      _ = try await customNetErrClient.executeOneClickUnsubscribe(
        senderEmail: "a@example.com", target: validTarget
      )
    }

    let customGenericErrClient = MailUnsubscribeClient(
      engine: engine,
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      transport: HardeningStubTransport { _ in
        throw UnsubStubFailure(text: "Bearer ya29.CustomErrLeak888")
      }
    )
    do {
      _ = try await customGenericErrClient.executeOneClickUnsubscribe(
        senderEmail: "a@example.com", target: validTarget
      )
      Issue.record("Expected custom transport failure")
    } catch let err as MailCleanupError {
      #expect(!err.description.contains("CustomErrLeak888"))
    }
  }
}
