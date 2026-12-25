// 提供基于 macOS Keychain 的第三方云盘 OAuth 令牌加密存储与非敏感 Client ID 槽位管理。

import Foundation
import Security

/// 保存单个第三方云盘账号的 OAuth 令牌与账号元数据，严格屏蔽字符串与调试打印输出。
public struct CloudOAuthCredentialRecord:
  Codable, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible
{
  public static let redactedDescription = "[REDACTED CloudOAuthCredentialRecord]"  // 凭证对象字符串化统一脱敏文案

  public let accessToken: String
  public let refreshToken: String?
  public let expiresAtEpochSecs: Int64
  public let tokenType: String
  public let scope: String?
  public let accountEmail: String
  public let accountDisplayName: String
  public let authMode: RemoteCloudAuthMode
  public let clientID: String

  public var description: String { Self.redactedDescription }
  public var debugDescription: String { Self.redactedDescription }

  /// 初始化单条第三方云盘 OAuth 凭证记录。
  public init(
    accessToken: String,
    refreshToken: String?,
    expiresAtEpochSecs: Int64,
    tokenType: String = "Bearer",
    scope: String? = nil,
    accountEmail: String = "",
    accountDisplayName: String = "",
    authMode: RemoteCloudAuthMode,
    clientID: String
  ) {
    self.accessToken = accessToken
    self.refreshToken = refreshToken
    self.expiresAtEpochSecs = expiresAtEpochSecs
    self.tokenType = tokenType
    self.scope = scope
    self.accountEmail = accountEmail
    self.accountDisplayName = accountDisplayName
    self.authMode = authMode
    self.clientID = clientID
  }

  /// 返回保留令牌并更新账号邮箱与显示名称的新凭证副本。
  public func withAccountInfo(email: String, displayName: String) -> CloudOAuthCredentialRecord {
    CloudOAuthCredentialRecord(
      accessToken: accessToken,
      refreshToken: refreshToken,
      expiresAtEpochSecs: expiresAtEpochSecs,
      tokenType: tokenType,
      scope: scope,
      accountEmail: email.isEmpty ? accountEmail : email,
      accountDisplayName: displayName.isEmpty ? accountDisplayName : displayName,
      authMode: authMode,
      clientID: clientID
    )
  }
}

/// 抽象第三方云盘 OAuth 令牌的本地加密存储边界（生产为 macOS Keychain，测试为内存替身）。
public protocol CloudOAuthCredentialStoring: Sendable {
  /// 原子保存或覆盖指定提供方的 OAuth 凭证记录。
  func save(_ record: CloudOAuthCredentialRecord, for provider: RemoteCloudProvider) throws
  /// 读取指定提供方的 OAuth 凭证记录，不存在时返回 nil。
  func load(for provider: RemoteCloudProvider) throws -> CloudOAuthCredentialRecord?
  /// 立即删除指定提供方的 OAuth 凭证记录（不存在时静默幂等成功）。
  func delete(for provider: RemoteCloudProvider) throws
  /// 清空全部第三方云盘提供方的 OAuth 凭证记录。
  func deleteAll() throws
  /// 列出当前已存储有效凭证的第三方云盘提供方列表。
  func connectedProviders() throws -> [RemoteCloudProvider]
}

/// 封装 Security.framework 底层 Keychain C 接口调用以便单元测试直接验证属性字典与并发重试路径。
struct KeychainOperations: Sendable {
  let add: @Sendable (CFDictionary) -> OSStatus
  let copyMatching: @Sendable (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
  let update: @Sendable (CFDictionary, CFDictionary) -> OSStatus
  let delete: @Sendable (CFDictionary) -> OSStatus

  static let live = KeychainOperations(  // 生产环境调用系统 Security Framework 的默认操作集合
    add: { query in SecItemAdd(query, nil) },
    copyMatching: { query, result in SecItemCopyMatching(query, result) },
    update: { query, attrs in SecItemUpdate(query, attrs) },
    delete: { query in SecItemDelete(query) }
  )
}

/// 基于 macOS Security Framework Keychain 的本机独占 OAuth 令牌存储实现。
public final class KeychainCloudOAuthStore: CloudOAuthCredentialStoring, @unchecked Sendable {
  public static let defaultServiceName = "dev.ohmymac.cloud.oauth.v1"  // macOS Keychain 通用密码服务标识

  private let serviceName: String
  private let operations: KeychainOperations
  private let lock = NSLock()

  /// 初始化基于指定 Keychain 服务名称的本机凭证存储。
  public convenience init(serviceName: String = defaultServiceName) {
    self.init(serviceName: serviceName, operations: .live)
  }

  /// 内部构造器，支持注入 Keychain 操作替身以验证属性契约与并发重试逻辑。
  init(serviceName: String = defaultServiceName, operations: KeychainOperations) {
    self.serviceName = serviceName
    self.operations = operations
  }

  /// 将 OAuth 凭证以仅本机解锁可用且禁止 iCloud 同步的安全策略串行化写入 macOS Keychain。
  public func save(
    _ record: CloudOAuthCredentialRecord,
    for provider: RemoteCloudProvider
  ) throws {
    let encoded = try JSONEncoder().encode(record)
    try lock.withLock {
      let baseQuery = baseQueryDictionary(for: provider)
      let updateAttributes: [String: Any] = [
        kSecValueData as String: encoded
      ]
      let updateStatus = operations.update(
        baseQuery as CFDictionary,
        updateAttributes as CFDictionary
      )
      if updateStatus == errSecSuccess {
        return
      }
      if updateStatus != errSecItemNotFound {
        throw RemoteCloudError.keychainFailure(updateStatus)
      }
      var addQuery = baseQuery
      addQuery[kSecValueData as String] = encoded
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
          throw RemoteCloudError.keychainFailure(retryStatus)
        }
        return
      }
      throw RemoteCloudError.keychainFailure(addStatus)
    }
  }

  /// 从 macOS Keychain 读取并解码指定提供方的 OAuth 凭证记录。
  public func load(for provider: RemoteCloudProvider) throws -> CloudOAuthCredentialRecord? {
    try lock.withLock {
      var query = baseQueryDictionary(for: provider)
      query[kSecReturnData as String] = kCFBooleanTrue
      query[kSecMatchLimit as String] = kSecMatchLimitOne
      var result: AnyObject?
      let status = operations.copyMatching(query as CFDictionary, &result)
      if status == errSecItemNotFound {
        return nil
      }
      guard status == errSecSuccess, let data = result as? Data else {
        throw RemoteCloudError.keychainFailure(status)
      }
      return try JSONDecoder().decode(CloudOAuthCredentialRecord.self, from: data)
    }
  }

  /// 立即从 macOS Keychain 删除指定提供方的全部凭证项。
  public func delete(for provider: RemoteCloudProvider) throws {
    try lock.withLock {
      let query = baseQueryDictionary(for: provider)
      let status = operations.delete(query as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else {
        throw RemoteCloudError.keychainFailure(status)
      }
    }
  }

  /// 清空当前服务命名空间下的全部第三方云盘 Keychain 凭证。
  public func deleteAll() throws {
    for provider in RemoteCloudProvider.allCases {
      try delete(for: provider)
    }
  }

  /// 返回当前在 macOS Keychain 中存在凭证记录的全部提供方。
  public func connectedProviders() throws -> [RemoteCloudProvider] {
    var connected: [RemoteCloudProvider] = []
    for provider in RemoteCloudProvider.allCases where try load(for: provider) != nil {
      connected.append(provider)
    }
    return connected
  }

  /// 构造精确绑定服务名、账号键与禁止云端同步属性的基础 Keychain 查询字典。
  private func baseQueryDictionary(for provider: RemoteCloudProvider) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: provider.rawValue,
      kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
    ]
  }
}

/// 面向单元测试与安全测试的线程安全内存态 OAuth 凭证存储替身（不触发系统 Keychain 弹窗）。
public final class InMemoryCloudOAuthCredentialStore:
  CloudOAuthCredentialStoring, @unchecked Sendable
{
  private let lock = NSLock()
  private var records: [RemoteCloudProvider: CloudOAuthCredentialRecord] = [:]

  /// 初始化可选预置凭证的内存态存储替身。
  public init(initialRecords: [RemoteCloudProvider: CloudOAuthCredentialRecord] = [:]) {
    self.records = initialRecords
  }

  /// 在内存映射中保存指定提供方的 OAuth 凭证。
  public func save(
    _ record: CloudOAuthCredentialRecord,
    for provider: RemoteCloudProvider
  ) throws {
    lock.withLock { records[provider] = record }
  }

  /// 从内存映射中读取指定提供方的 OAuth 凭证。
  public func load(for provider: RemoteCloudProvider) throws -> CloudOAuthCredentialRecord? {
    lock.withLock { records[provider] }
  }

  /// 从内存映射中立即移除指定提供方的 OAuth 凭证。
  public func delete(for provider: RemoteCloudProvider) throws {
    _ = lock.withLock { records.removeValue(forKey: provider) }
  }

  /// 清空内存中保存的全部 OAuth 凭证。
  public func deleteAll() throws {
    lock.withLock { records.removeAll() }
  }

  /// 返回当前内存中已存储凭证的提供方有序列表。
  public func connectedProviders() throws -> [RemoteCloudProvider] {
    lock.withLock {
      RemoteCloudProvider.allCases.filter { records[$0] != nil }
    }
  }
}

/// 管理第三方云盘官方预留 Client ID 槽位与用户自备 BYO 公开 Client ID（绝不保存任何令牌或密钥）。
public final class CloudOAuthClientConfigStore: @unchecked Sendable {
  private static let byoKeyPrefix =  // 存储公开 BYO Client ID 的键前缀
    "dev.ohmymac.cloud.oauth.byoClientID."

  private let engine: any OhMyMacEngineProtocol
  private let userDefaults: UserDefaults
  private let officialClientIDs: [RemoteCloudProvider: String]
  private let lock = NSLock()

  /// 初始化 OAuth Client ID 配置存储并从 Info.plist 字典读取可选官方预留槽位。
  public init(
    engine: any OhMyMacEngineProtocol,
    userDefaults: UserDefaults = .standard,
    infoDictionary: [String: Any]? = Bundle.main.infoDictionary
  ) {
    self.engine = engine
    self.userDefaults = userDefaults
    var official: [RemoteCloudProvider: String] = [:]
    for provider in RemoteCloudProvider.allCases {
      if let raw = infoDictionary?[provider.officialClientIDPlistKey] as? String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty,
          let validated = try? engine.validateRemoteCloudClientID(
            provider: provider, clientID: trimmed)
        {
          official[provider] = validated
        }
      }
    }
    self.officialClientIDs = official
  }

  /// 查询指定提供方当前的官方槽位、用户 BYO Client ID 及生效认证模式。
  public func status(for provider: RemoteCloudProvider) -> RemoteCloudClientConfigStatus {
    let descriptor = engine.remoteCloudOAuthDescriptor(provider: provider)
    let byo = lock.withLock {
      userDefaults.string(forKey: Self.byoKeyPrefix + provider.rawValue)?
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    let validBYO: String? =
      if let byo, !byo.isEmpty,
        let checked = try? engine.validateRemoteCloudClientID(provider: provider, clientID: byo)
      {
        checked
      } else {
        nil
      }
    return RemoteCloudClientConfigStatus(
      provider: provider,
      officialClientID: officialClientIDs[provider],
      byoClientID: validBYO,
      redirectURI: descriptor.redirectURI
    )
  }

  /// 严格校验并持久化保存指定提供方的公开 BYO OAuth Client ID（严禁写入密钥或令牌）。
  public func saveBYOClientID(
    _ rawClientID: String,
    for provider: RemoteCloudProvider
  ) throws -> RemoteCloudClientConfigStatus {
    let validated: String
    do {
      validated = try engine.validateRemoteCloudClientID(provider: provider, clientID: rawClientID)
    } catch {
      throw RemoteCloudError.invalidClientID(CloudTokenRedactor.redactedError(error))
    }
    lock.withLock {
      userDefaults.set(validated, forKey: Self.byoKeyPrefix + provider.rawValue)
    }
    return status(for: provider)
  }

  /// 清除指定提供方已保存的用户自备 BYO OAuth Client ID 并回退至官方槽位或未配置态。
  public func clearBYOClientID(
    for provider: RemoteCloudProvider
  ) -> RemoteCloudClientConfigStatus {
    lock.withLock {
      userDefaults.removeObject(forKey: Self.byoKeyPrefix + provider.rawValue)
    }
    return status(for: provider)
  }
}
