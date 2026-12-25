// 提供基于 macOS Keychain 的邮箱密码与 OAuth 令牌独占加密存储，及独立非敏感邮箱账号档案存储。

import Foundation
import Security

/// 保存单个邮箱账号的敏感认证凭据（严格屏蔽日志与调试输出，仅存于 macOS Keychain）。
public struct MailCredentialRecord:
  Codable, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible
{
  public static let redactedDescription = "[REDACTED MailCredentialRecord]"  // 邮箱凭证字符串化统一脱敏文案

  public let accountID: String
  public let authKind: MailAuthKind
  public let appPassword: String?
  public let oauthAccessToken: String?
  public let oauthRefreshToken: String?
  public let oauthExpiresAtEpochSecs: Int64?
  public let oauthClientID: String?

  public var description: String { Self.redactedDescription }
  public var debugDescription: String { Self.redactedDescription }

  /// 初始化单条邮箱敏感凭据记录。
  public init(
    accountID: String,
    authKind: MailAuthKind,
    appPassword: String? = nil,
    oauthAccessToken: String? = nil,
    oauthRefreshToken: String? = nil,
    oauthExpiresAtEpochSecs: Int64? = nil,
    oauthClientID: String? = nil
  ) {
    self.accountID = accountID
    self.authKind = authKind
    self.appPassword = appPassword
    self.oauthAccessToken = oauthAccessToken
    self.oauthRefreshToken = oauthRefreshToken
    self.oauthExpiresAtEpochSecs = oauthExpiresAtEpochSecs
    self.oauthClientID = oauthClientID
  }

  /// 返回该凭证中所有非空敏感字符串列表，供诊断与错误文本强制脱敏使用。
  public var sensitiveValues: [String] {
    [appPassword, oauthAccessToken, oauthRefreshToken].compactMap { value in
      guard let value, !value.isEmpty else { return nil }
      return value
    }
  }
}

/// 抽象邮箱敏感凭据的本地安全存储边界（生产为 macOS Keychain，测试为内存替身）。
public protocol MailCredentialStoring: Sendable {
  /// 原子保存或覆盖指定邮箱账号的敏感凭据记录。
  func save(_ record: MailCredentialRecord, forAccountID accountID: String) throws
  /// 读取指定邮箱账号的敏感凭据记录，不存在时返回 nil。
  func load(forAccountID accountID: String) throws -> MailCredentialRecord?
  /// 立即删除指定邮箱账号的敏感凭据记录（不存在时静默幂等成功）。
  func delete(forAccountID accountID: String) throws
}

/// 封装 Security.framework 底层 Keychain C 接口调用以便单元测试直接审计属性契约。
struct MailKeychainOperations: Sendable {
  let add: @Sendable (CFDictionary) -> OSStatus
  let copyMatching: @Sendable (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
  let update: @Sendable (CFDictionary, CFDictionary) -> OSStatus
  let delete: @Sendable (CFDictionary) -> OSStatus

  static let live = MailKeychainOperations(  // 生产环境调用系统 Security.framework 的默认操作集合
    add: { query in SecItemAdd(query, nil) },
    copyMatching: { query, result in SecItemCopyMatching(query, result) },
    update: { query, attrs in SecItemUpdate(query, attrs) },
    delete: { query in SecItemDelete(query) }
  )
}

/// 基于 macOS Keychain 的本机独占邮箱凭据存储实现（禁止 iCloud 同步，仅本机解锁可访问）。
public final class KeychainMailCredentialStore: MailCredentialStoring, @unchecked Sendable {
  public static let defaultServiceName = "dev.ohmymac.mail.imap.v1"  // 邮箱 Keychain 通用密码服务标识

  private let serviceName: String
  private let operations: MailKeychainOperations
  private let lock = NSLock()

  /// 初始化基于指定 Keychain 服务名称的本机邮箱凭证存储。
  public convenience init(serviceName: String = defaultServiceName) {
    self.init(serviceName: serviceName, operations: .live)
  }

  /// 内部构造器，支持注入 Keychain 操作替身以验证属性契约与并发重复项重试。
  init(serviceName: String = defaultServiceName, operations: MailKeychainOperations) {
    self.serviceName = serviceName
    self.operations = operations
  }

  /// 以本机解锁独占且禁止同步策略串行化写入或更新邮箱敏感凭据。
  public func save(_ record: MailCredentialRecord, forAccountID accountID: String) throws {
    let encoded = try JSONEncoder().encode(record)
    try lock.withLock {
      let baseQuery = baseQueryDictionary(forAccountID: accountID)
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
        throw MailCleanupError.keychainFailure(updateStatus)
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
          throw MailCleanupError.keychainFailure(retryStatus)
        }
        return
      }
      throw MailCleanupError.keychainFailure(addStatus)
    }
  }

  /// 从 macOS Keychain 读取并解码指定邮箱账号的敏感凭据记录。
  public func load(forAccountID accountID: String) throws -> MailCredentialRecord? {
    try lock.withLock {
      var query = baseQueryDictionary(forAccountID: accountID)
      query[kSecReturnData as String] = kCFBooleanTrue
      query[kSecMatchLimit as String] = kSecMatchLimitOne
      var result: AnyObject?
      let status = operations.copyMatching(query as CFDictionary, &result)
      if status == errSecItemNotFound {
        return nil
      }
      guard status == errSecSuccess, let data = result as? Data else {
        throw MailCleanupError.keychainFailure(status)
      }
      return try JSONDecoder().decode(MailCredentialRecord.self, from: data)
    }
  }

  /// 立即从 macOS Keychain 彻底删除指定邮箱账号的全部敏感凭据。
  public func delete(forAccountID accountID: String) throws {
    try lock.withLock {
      let query = baseQueryDictionary(forAccountID: accountID)
      let status = operations.delete(query as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else {
        throw MailCleanupError.keychainFailure(status)
      }
    }
  }

  /// 构造绑定服务名、账号键且显式禁止 iCloud 同步的基础 Keychain 查询字典。
  private func baseQueryDictionary(forAccountID accountID: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: accountID,
      kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
    ]
  }
}

/// 面向单元测试与安全测试的线程安全内存态邮箱凭证存储替身（不触发系统 Keychain 弹窗）。
public final class InMemoryMailCredentialStore: MailCredentialStoring, @unchecked Sendable {
  private let lock = NSLock()
  private var records: [String: MailCredentialRecord] = [:]

  /// 初始化可选预置凭据的内存态邮箱凭证存储替身。
  public init(initialRecords: [String: MailCredentialRecord] = [:]) {
    self.records = initialRecords
  }

  /// 在内存映射中保存指定账号的邮箱敏感凭据。
  public func save(_ record: MailCredentialRecord, forAccountID accountID: String) throws {
    lock.withLock { records[accountID] = record }
  }

  /// 从内存映射中读取指定账号的邮箱敏感凭据。
  public func load(forAccountID accountID: String) throws -> MailCredentialRecord? {
    lock.withLock { records[accountID] }
  }

  /// 从内存映射中立即移除指定账号的邮箱敏感凭据。
  public func delete(forAccountID accountID: String) throws {
    _ = lock.withLock { records.removeValue(forKey: accountID) }
  }
}

/// 独立持久化非敏感邮箱账号连接档案（绝不写入任何密码、授权码或 OAuth 令牌）。
public final class MailAccountProfileStore: @unchecked Sendable {
  public static let defaultStorageKey = "dev.ohmymac.mail.accountProfiles.v1"  // 偏好设置非敏感邮箱档案键名

  private let userDefaults: UserDefaults
  private let storageKey: String
  private let lock = NSLock()

  /// 初始化非敏感邮箱账号档案存储。
  public init(
    userDefaults: UserDefaults = .standard,
    storageKey: String = defaultStorageKey
  ) {
    self.userDefaults = userDefaults
    self.storageKey = storageKey
  }

  /// 读取全部已配置的非敏感邮箱账号档案列表。
  public func loadAll() -> [MailAccountProfile] {
    lock.withLock {
      guard let data = userDefaults.data(forKey: storageKey),
        let profiles = try? JSONDecoder().decode([MailAccountProfile].self, from: data)
      else {
        return []
      }
      return profiles
    }
  }

  /// 新增或覆盖单条非敏感邮箱账号档案。
  public func upsert(_ profile: MailAccountProfile) throws {
    try lock.withLock {
      var list = unlockedLoadAll()
      if let idx = list.firstIndex(where: { $0.id == profile.id }) {
        list[idx] = profile
      } else {
        list.append(profile)
      }
      try unlockedSaveAll(list)
    }
  }

  /// 按账号标识移除非敏感邮箱档案。
  public func remove(accountID: String) throws {
    try lock.withLock {
      let remaining = unlockedLoadAll().filter { $0.id != accountID }
      try unlockedSaveAll(remaining)
    }
  }

  /// 锁内读取已编码的非敏感邮箱档案数组。
  private func unlockedLoadAll() -> [MailAccountProfile] {
    guard let data = userDefaults.data(forKey: storageKey),
      let profiles = try? JSONDecoder().decode([MailAccountProfile].self, from: data)
    else {
      return []
    }
    return profiles
  }

  /// 锁内编码并持久化非敏感邮箱档案数组。
  private func unlockedSaveAll(_ profiles: [MailAccountProfile]) throws {
    let encoded = try JSONEncoder().encode(profiles)
    userDefaults.set(encoded, forKey: storageKey)
  }
}
