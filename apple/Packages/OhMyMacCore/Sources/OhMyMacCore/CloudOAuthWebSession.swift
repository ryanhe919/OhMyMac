// 提供基于 Apple ASWebAuthenticationSession 的强持有、临时隐私模式且支持 Task 取消的浏览器授权封装。

import AppKit
import AuthenticationServices
import Foundation

/// 抽象系统浏览器 OAuth 2.0 交互式授权会话启动能力，便于安全与单元测试注入可控回调。
public protocol CloudOAuthWebAuthenticating: Sendable {
  /// 拉起临时隐私浏览器会话完成用户登录并返回自定义回调协议 URL。
  func authenticate(url: URL, callbackScheme: String) async throws -> URL
}

/// 为 macOS `ASWebAuthenticationSession` 提供主窗口锚点的呈现上下文代理。
@MainActor
private final class MacWebAuthPresentationAnchor: NSObject,
  ASWebAuthenticationPresentationContextProviding
{
  /// 返回当前活跃主窗口或兜底空窗口作为系统授权弹层锚点。
  func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
    NSApplication.shared.keyWindow
      ?? NSApplication.shared.mainWindow
      ?? NSApplication.shared.windows.first
      ?? ASPresentationAnchor()
  }
}

/// 在主线程强持有活跃 `ASWebAuthenticationSession` 与锚点并保证取消与回调至多恢复一次。
@MainActor
private final class ActiveWebAuthSessionBox {
  private var session: ASWebAuthenticationSession?
  private var anchor: MacWebAuthPresentationAnchor?
  private var continuation: CheckedContinuation<URL, any Error>?
  private var cancelled = false

  /// 绑定 continuation 并启动临时隐私模式的系统 OAuth 浏览器授权会话。
  func start(
    url: URL,
    callbackScheme: String,
    continuation: CheckedContinuation<URL, any Error>
  ) {
    if cancelled {
      continuation.resume(throwing: RemoteCloudError.authorizationCancelled)
      return
    }
    self.continuation = continuation
    let anchor = MacWebAuthPresentationAnchor()
    self.anchor = anchor
    let session = ASWebAuthenticationSession(
      url: url,
      callbackURLScheme: callbackScheme
    ) { [weak self] callbackURL, error in
      Task { @MainActor [weak self] in
        self?.handleCompletion(callbackURL: callbackURL, error: error)
      }
    }
    session.presentationContextProvider = anchor
    session.prefersEphemeralWebBrowserSession = true
    self.session = session
    if !session.start() {
      finish(
        with: .failure(
          RemoteCloudError.authorizationDenied("Failed to launch authentication session")
        )
      )
    }
  }

  /// 响应 Swift Task 取消并立即取消系统授权弹窗并释放强引用。
  func cancel() {
    cancelled = true
    session?.cancel()
    finish(with: .failure(RemoteCloudError.authorizationCancelled))
  }

  /// 处理系统授权回调结果并映射为用户取消或脱敏错误。
  private func handleCompletion(callbackURL: URL?, error: (any Error)?) {
    if let callbackURL {
      finish(with: .success(callbackURL))
      return
    }
    if let authError = error as? ASWebAuthenticationSessionError,
      authError.code == .canceledLogin
    {
      finish(with: .failure(RemoteCloudError.authorizationCancelled))
      return
    }
    let message = error.map { CloudTokenRedactor.redactedError($0) } ?? "Authorization failed"
    finish(with: .failure(RemoteCloudError.authorizationDenied(message)))
  }

  /// 原子恢复挂起 continuation 并立即释放会话与窗口锚点强引用。
  private func finish(with result: Result<URL, any Error>) {
    let cont = continuation
    continuation = nil
    session = nil
    anchor = nil
    cont?.resume(with: result)
  }
}

/// 基于 Apple `ASWebAuthenticationSession` 且强制开启临时隐私会话与强持有生命周期的生产级启动器。
public final class ASWebAuthenticationSessionLauncher: CloudOAuthWebAuthenticating, Sendable {
  /// 初始化系统浏览器 OAuth 授权启动器。
  public init() {}

  /// 在主线程启动开启 `prefersEphemeralWebBrowserSession` 且支持 Task 取消的系统授权会话。
  @MainActor
  public func authenticate(url: URL, callbackScheme: String) async throws -> URL {
    let box = ActiveWebAuthSessionBox()
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        box.start(url: url, callbackScheme: callbackScheme, continuation: continuation)
      }
    } onCancel: {
      Task { @MainActor in
        box.cancel()
      }
    }
  }
}
