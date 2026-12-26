// 提供基于 macOS Keychain 的大模型 API Key 与 OpenAI Codex OAuth 凭证加密独占存储。

import Foundation
import Security

/// 保存单个 API Key 类提供商的加密密钥凭证，严格屏蔽所有字符串与调试输出。
public struct AIAPIKeyCredential:
  Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible
{
  public static let redactedDescription = "[REDACTED AIAPIKeyCredential]"  // API 密钥凭证脱敏描述文案
  private static let minHintLength = 12  // 生成前后缀脱敏提示所需的最小密钥长度

  public let apiKey: String
  public let updatedAtEpochSecs: Int64

  public var description: String { Self.redactedDescription }
  public var debugDescription: String { Self.redactedDescription }

  /// 返回仅含安全前缀与末四位字符的脱敏提示，绝不暴露有效密钥主体。
  public var maskedHint: String {
    let trimmed = apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.count >= Self.minHintLength else {
      return "••••"
    }
    let suffix = String(trimmed.suffix(4))
    if trimmed.hasPrefix("sk-proj-") {
      return "sk-proj-...\(suffix)"
    }
    if trimmed.hasPrefix("sk-") {
      return "sk-...\(suffix)"
    }
    if trimmed.hasPrefix("AIza") {
      return "AIza...\(suffix)"
    }
    let prefix = String(trimmed.prefix(4))
    return "\(prefix)...\(suffix)"
  }

  /// 初始化 API Key 凭证并记录更新时间戳。
  public init(apiKey: String, updatedAtEpochSecs: Int64) {
    self.apiKey = apiKey
    self.updatedAtEpochSecs = updatedAtEpochSecs
  }
}

/// 保存 OpenAI Codex OAuth 令牌与账号元数据，严格屏蔽字符串与调试输出。
public struct AICodexOAuthCredential:
  Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible
{
  public static let redactedDescription =  // Codex OAuth 凭证脱敏描述文案
    "[REDACTED AICodexOAuthCredential]"

  public let accessToken: String
  public let refreshToken: String
  public let idToken: String?
  public let accountID: String?
  public let accountEmail: String?
  public let expiresAtEpochSecs: Int64
  public let updatedAtEpochSecs: Int64

  public var description: String { Self.redactedDescription }
  public var debugDescription: String { Self.redactedDescription }

  /// 初始化 OpenAI Codex OAuth 凭证记录。
  public init(
    accessToken: String,
    refreshToken: String,
    idToken: String? = nil,
    accountID: String? = nil,
    accountEmail: String? = nil,
    expiresAtEpochSecs: Int64,
    updatedAtEpochSecs: Int64
  ) {
    self.accessToken = accessToken
    self.refreshToken = refreshToken
    self.idToken = idToken
    self.accountID = accountID
    self.accountEmail = accountEmail
    self.expiresAtEpochSecs = expiresAtEpochSecs
    self.updatedAtEpochSecs = updatedAtEpochSecs
  }
}

/// 抽象 AI 提供商密钥与 OAuth 令牌的本地加密存储边界（生产为 Keychain，测试为内存替身）。
public protocol AICredentialStoring: Sendable {
  /// 保存或覆盖指定 API Key 提供商的密钥凭证。
  func saveAPIKey(_ credential: AIAPIKeyCredential, for provider: AIProviderKind) throws
  /// 读取指定 API Key 提供商的密钥凭证，未配置时返回 nil。
  func loadAPIKey(for provider: AIProviderKind) throws -> AIAPIKeyCredential?
  /// 删除指定 API Key 提供商的密钥凭证（不存在时幂等成功）。
  func deleteAPIKey(for provider: AIProviderKind) throws
  /// 原子保存或轮换 OpenAI Codex OAuth 凭证。
  func saveCodexOAuth(_ credential: AICodexOAuthCredential) throws
  /// 读取已保存的 OpenAI Codex OAuth 凭证，未登录时返回 nil。
  func loadCodexOAuth() throws -> AICodexOAuthCredential?
  /// 删除已保存的 OpenAI Codex OAuth 凭证（不存在时幂等成功）。
  func deleteCodexOAuth() throws
  /// 删除任意指定提供商对应的本地凭证。
  func deleteCredential(for provider: AIProviderKind) throws
  /// 清空全部 AI 提供商凭证。
  func deleteAll() throws
}

/// 封装 Security.framework 底层 Keychain C 接口调用以便单测直接验证属性字典与并发重试。
struct AIKeychainOperations: Sendable {
  let add: @Sendable (CFDictionary) -> OSStatus
  let copyMatching: @Sendable (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
  let update: @Sendable (CFDictionary, CFDictionary) -> OSStatus
  let delete: @Sendable (CFDictionary) -> OSStatus

  static let live = AIKeychainOperations(  // 生产环境调用系统 Security Framework 的默认操作集合
    add: { query in SecItemAdd(query, nil) },
    copyMatching: { query, result in SecItemCopyMatching(query, result) },
    update: { query, attrs in SecItemUpdate(query, attrs) },
    delete: { query in SecItemDelete(query) }
  )
}

/// 基于 macOS Keychain 的本机独占、禁止 iCloud 同步的 AI 凭证加密存储实现。
public final class KeychainAICredentialStore: AICredentialStoring, @unchecked Sendable {
  public static let defaultServiceName = "dev.ohmymac.ai.credentials.v1"  // AI 凭证专用 Keychain 服务名称

  private let serviceName: String
  private let operations: AIKeychainOperations
  private let lock = NSLock()

  /// 使用默认或自定义 Keychain 服务标识初始化生产级 AI 凭证存储。
  public convenience init(serviceName: String = defaultServiceName) {
    self.init(serviceName: serviceName, operations: .live)
  }

  /// 内部构造器，支持注入 Keychain 操作替身以验证属性契约与冲突重试。
  init(serviceName: String = defaultServiceName, operations: AIKeychainOperations) {
    self.serviceName = serviceName
    self.operations = operations
  }

  /// 将指定提供商的 API Key 以仅本机解锁可用且禁止同步属性写入 Keychain。
  public func saveAPIKey(_ credential: AIAPIKeyCredential, for provider: AIProviderKind) throws {
    guard provider != .openAICodexOAuth else {
      throw AIReviewError.invalidAPIKey
    }
    let data = try JSONEncoder().encode(credential)
    try upsertData(data, account: accountKey(for: provider))
  }

  /// 从 Keychain 读取指定提供商的 API Key 凭证。
  public func loadAPIKey(for provider: AIProviderKind) throws -> AIAPIKeyCredential? {
    guard provider != .openAICodexOAuth else { return nil }
    guard let data = try loadData(account: accountKey(for: provider)) else { return nil }
    return try JSONDecoder().decode(AIAPIKeyCredential.self, from: data)
  }

  /// 从 Keychain 删除指定提供商的 API Key 凭证。
  public func deleteAPIKey(for provider: AIProviderKind) throws {
    guard provider != .openAICodexOAuth else { return }
    try deleteData(account: accountKey(for: provider))
  }

  /// 将 OpenAI Codex OAuth 凭证原子写入 Keychain。
  public func saveCodexOAuth(_ credential: AICodexOAuthCredential) throws {
    let data = try JSONEncoder().encode(credential)
    try upsertData(data, account: accountKey(for: .openAICodexOAuth))
  }

  /// 从 Keychain 读取 OpenAI Codex OAuth 凭证。
  public func loadCodexOAuth() throws -> AICodexOAuthCredential? {
    guard let data = try loadData(account: accountKey(for: .openAICodexOAuth)) else { return nil }
    return try JSONDecoder().decode(AICodexOAuthCredential.self, from: data)
  }

  /// 从 Keychain 删除 OpenAI Codex OAuth 凭证。
  public func deleteCodexOAuth() throws {
    try deleteData(account: accountKey(for: .openAICodexOAuth))
  }

  /// 按提供商类型路由删除对应 Keychain 凭证项。
  public func deleteCredential(for provider: AIProviderKind) throws {
    try deleteData(account: accountKey(for: provider))
  }

  /// 清空当前服务命名空间下所有 AI 提供商的 Keychain 凭证。
  public func deleteAll() throws {
    for provider in AIProviderKind.allCases {
      try deleteData(account: accountKey(for: provider))
    }
  }

  /// 执行先更新后新增并处理并发重复冲突的原子 Keychain 写入。
  private func upsertData(_ data: Data, account: String) throws {
    try lock.withLock {
      let baseQuery = baseQueryDictionary(account: account)
      let updateAttributes: [String: Any] = [
        kSecValueData as String: data
      ]
      let updateStatus = operations.update(
        baseQuery as CFDictionary,
        updateAttributes as CFDictionary
      )
      if updateStatus == errSecSuccess {
        return
      }
      if updateStatus != errSecItemNotFound {
        throw AIReviewError.invalidResponse("Keychain update failed (OSStatus \(updateStatus))")
      }
      var addQuery = baseQuery
      addQuery[kSecValueData as String] = data
      addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      let addStatus = operations.add(addQuery as CFDictionary)
      if addStatus == errSecSuccess {
        return
      }
      if addStatus == errSecDuplicateItem {
        let retryStatus = operations.update(
          baseQuery as CFDictionary,
          updateAttributes as CFDictionary
        )
        guard retryStatus == errSecSuccess else {
          throw AIReviewError.invalidResponse("Keychain retry failed (OSStatus \(retryStatus))")
        }
        return
      }
      throw AIReviewError.invalidResponse("Keychain add failed (OSStatus \(addStatus))")
    }
  }

  /// 从 Keychain 读取指定账号键对应的原始字节载荷。
  private func loadData(account: String) throws -> Data? {
    try lock.withLock {
      var query = baseQueryDictionary(account: account)
      query[kSecReturnData as String] = kCFBooleanTrue
      query[kSecMatchLimit as String] = kSecMatchLimitOne
      var result: AnyObject?
      let status = operations.copyMatching(query as CFDictionary, &result)
      if status == errSecItemNotFound {
        return nil
      }
      guard status == errSecSuccess, let data = result as? Data else {
        throw AIReviewError.invalidResponse("Keychain read failed (OSStatus \(status))")
      }
      return data
    }
  }

  /// 幂等删除指定账号键对应的 Keychain 凭证项。
  private func deleteData(account: String) throws {
    try lock.withLock {
      let query = baseQueryDictionary(account: account)
      let status = operations.delete(query as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else {
        throw AIReviewError.invalidResponse("Keychain delete failed (OSStatus \(status))")
      }
    }
  }

  /// 生成按提供商隔离的 Keychain 账号标识键。
  private func accountKey(for provider: AIProviderKind) -> String {
    "provider.\(provider.rawValue)"
  }

  /// 构造包含服务名、账号键与禁止 iCloud 同步属性的基础 Keychain 查询字典。
  private func baseQueryDictionary(account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: account,
      kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
    ]
  }
}

/// 面向单元测试、安全测试与离线演示的线程安全内存态 AI 凭证存储替身。
public final class InMemoryAICredentialStore: AICredentialStoring, @unchecked Sendable {
  private let lock = NSLock()
  private var apiKeys: [AIProviderKind: AIAPIKeyCredential]
  private var codexOAuth: AICodexOAuthCredential?

  /// 使用可选初始 API Key 与 Codex OAuth 凭证初始化内存态存储。
  public init(
    apiKeys: [AIProviderKind: AIAPIKeyCredential] = [:],
    codexOAuth: AICodexOAuthCredential? = nil
  ) {
    self.apiKeys = apiKeys
    self.codexOAuth = codexOAuth
  }

  /// 在内存字典中保存指定提供商的 API Key 凭证。
  public func saveAPIKey(_ credential: AIAPIKeyCredential, for provider: AIProviderKind) throws {
    guard provider != .openAICodexOAuth else {
      throw AIReviewError.invalidAPIKey
    }
    lock.withLock { apiKeys[provider] = credential }
  }

  /// 从内存字典读取指定提供商的 API Key 凭证。
  public func loadAPIKey(for provider: AIProviderKind) throws -> AIAPIKeyCredential? {
    lock.withLock { apiKeys[provider] }
  }

  /// 从内存字典移除指定提供商的 API Key 凭证。
  public func deleteAPIKey(for provider: AIProviderKind) throws {
    _ = lock.withLock { apiKeys.removeValue(forKey: provider) }
  }

  /// 在内存中保存 OpenAI Codex OAuth 凭证。
  public func saveCodexOAuth(_ credential: AICodexOAuthCredential) throws {
    lock.withLock { codexOAuth = credential }
  }

  /// 从内存读取 OpenAI Codex OAuth 凭证。
  public func loadCodexOAuth() throws -> AICodexOAuthCredential? {
    lock.withLock { codexOAuth }
  }

  /// 从内存清除 OpenAI Codex OAuth 凭证。
  public func deleteCodexOAuth() throws {
    lock.withLock { codexOAuth = nil }
  }

  /// 删除指定提供商在内存中的所有凭证。
  public func deleteCredential(for provider: AIProviderKind) throws {
    if provider == .openAICodexOAuth {
      try deleteCodexOAuth()
    } else {
      try deleteAPIKey(for: provider)
    }
  }

  /// 清空内存中保存的全部 AI 凭证。
  public func deleteAll() throws {
    lock.withLock {
      apiKeys.removeAll()
      codexOAuth = nil
    }
  }
}
