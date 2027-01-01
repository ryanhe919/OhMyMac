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
final class MacWebAuthPresentationAnchor: NSObject,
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

/// 抽象单次系统隐私浏览器 OAuth 会话的启动与取消操作，便于无弹窗单元测试驱动完整状态机。
@MainActor
protocol CloudWebAuthSessionDriving: AnyObject {
  /// 控制是否启用不共享 Cookie 的临时隐私浏览器会话。
  var prefersEphemeralWebBrowserSession: Bool { get set }
  /// 启动授权会话并返回系统是否接受启动。
  func start() -> Bool
  /// 立即取消当前活跃授权会话。
  func cancel()
}

/// 持有真实 `ASWebAuthenticationSession` 与窗口锚点的生产级授权会话驱动器。
@MainActor
final class LiveASWebAuthSessionDriver: CloudWebAuthSessionDriving {
  private let session: ASWebAuthenticationSession
  private let anchor: MacWebAuthPresentationAnchor

  var prefersEphemeralWebBrowserSession: Bool {
    get { session.prefersEphemeralWebBrowserSession }
    set { session.prefersEphemeralWebBrowserSession = newValue }
  }

  /// 初始化真实系统授权会话并绑定主窗口呈现锚点。
  init(
    url: URL,
    callbackScheme: String,
    completionHandler: @escaping @Sendable (URL?, (any Error)?) -> Void
  ) {
    let anchor = MacWebAuthPresentationAnchor()
    let session = ASWebAuthenticationSession(
      url: url,
      callbackURLScheme: callbackScheme,
      completionHandler: completionHandler
    )
    session.presentationContextProvider = anchor
    self.anchor = anchor
    self.session = session
  }

  /// 启动系统交互式 OAuth 浏览器授权弹层。
  func start() -> Bool {
    session.start()
  }

  /// 取消当前活跃的系统 OAuth 浏览器授权弹层。
  func cancel() {
    session.cancel()
  }
}

/// 在主线程强持有活跃授权会话驱动器并保证取消与回调至多恢复一次。
@MainActor
private final class ActiveWebAuthSessionBox {
  typealias SessionFactory =
    @MainActor @Sendable (
      URL, String, @escaping @Sendable (URL?, (any Error)?) -> Void
    ) -> any CloudWebAuthSessionDriving

  private let sessionFactory: SessionFactory
  private var session: (any CloudWebAuthSessionDriving)?
  private var continuation: CheckedContinuation<URL, any Error>?
  private var cancelled = false

  /// 使用会话驱动工厂初始化主线程强持有状态盒。
  init(sessionFactory: @escaping SessionFactory) {
    self.sessionFactory = sessionFactory
  }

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
    let session = sessionFactory(url, callbackScheme) { [weak self] callbackURL, error in
      Task { @MainActor [weak self] in
        self?.handleCompletion(callbackURL: callbackURL, error: error)
      }
    }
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

  /// 原子恢复挂起 continuation 并立即释放会话强引用。
  private func finish(with result: Result<URL, any Error>) {
    let cont = continuation
    continuation = nil
    session = nil
    cont?.resume(with: result)
  }
}

/// 基于 Apple `ASWebAuthenticationSession` 且强制开启临时隐私会话与强持有生命周期的生产级启动器。
public final class ASWebAuthenticationSessionLauncher: CloudOAuthWebAuthenticating, Sendable {
  private let sessionFactory:
    @MainActor @Sendable (
      URL, String, @escaping @Sendable (URL?, (any Error)?) -> Void
    ) -> any CloudWebAuthSessionDriving

  /// 初始化系统浏览器 OAuth 授权启动器。
  public init() {
    self.sessionFactory = { url, scheme, completion in
      LiveASWebAuthSessionDriver(url: url, callbackScheme: scheme, completionHandler: completion)
    }
  }

  /// 内部测试构造器，支持注入无弹窗会话驱动工厂以验证临时模式、取消与错误脱敏。
  init(
    sessionFactory:
      @escaping @MainActor @Sendable (
        URL, String, @escaping @Sendable (URL?, (any Error)?) -> Void
      ) -> any CloudWebAuthSessionDriving
  ) {
    self.sessionFactory = sessionFactory
  }

  /// 在主线程启动开启 `prefersEphemeralWebBrowserSession` 且支持 Task 取消的系统授权会话。
  @MainActor
  public func authenticate(url: URL, callbackScheme: String) async throws -> URL {
    let box = ActiveWebAuthSessionBox(sessionFactory: sessionFactory)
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
