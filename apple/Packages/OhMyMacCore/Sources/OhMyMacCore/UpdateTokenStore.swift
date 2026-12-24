import Foundation
import Security

/// Secure storage abstraction for an optional GitHub Personal Access Token
/// (needed only when checking releases on a private GitHub repository).
public protocol UpdateTokenStore: Sendable {
  func loadToken() -> String?
  func saveToken(_ token: String) throws
  func deleteToken() throws
}

/// macOS Keychain-backed token store so credentials are never persisted in plaintext `UserDefaults`.
public final class KeychainUpdateTokenStore: UpdateTokenStore, Sendable {
  private let service: String
  private let account: String

  public init(
    service: String = "dev.ohmymac.app.updater",
    account: String = "github-token"
  ) {
    self.service = service
    self.account = account
  }

  public func loadToken() -> String? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else {
      return nil
    }
    let decoded = String(data: data, encoding: .utf8)?
      .trimmingCharacters(in: .whitespacesAndNewlines)
    return decoded?.isEmpty == false ? decoded : nil
  }

  public func saveToken(_ token: String) throws {
    let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else {
      try deleteToken()
      return
    }

    let data = Data(trimmed.utf8)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let attributes: [String: Any] = [
      kSecValueData as String: data
    ]

    let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    if updateStatus == errSecSuccess {
      return
    }
    if updateStatus == errSecItemNotFound {
      var addQuery = query
      addQuery[kSecValueData as String] = data
      addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
      let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
      guard addStatus == errSecSuccess else {
        throw AppUpdateError.fileOperationFailed("Keychain 保存凭证失败（状态码 \(addStatus)）")
      }
      return
    }

    throw AppUpdateError.fileOperationFailed("Keychain 更新凭证失败（状态码 \(updateStatus)）")
  }

  public func deleteToken() throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw AppUpdateError.fileOperationFailed("Keychain 删除凭证失败（状态码 \(status)）")
    }
  }
}

/// Deterministic in-memory token store for unit tests and Xcode Previews.
public final class InMemoryUpdateTokenStore: UpdateTokenStore, @unchecked Sendable {
  private let lock = NSLock()
  private var storedToken: String?

  public init(initialToken: String? = nil) {
    self.storedToken = initialToken
  }

  public func loadToken() -> String? {
    lock.withLock { storedToken }
  }

  public func saveToken(_ token: String) throws {
    let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
    lock.withLock {
      storedToken = trimmed.isEmpty ? nil : trimmed
    }
  }

  public func deleteToken() throws {
    lock.withLock {
      storedToken = nil
    }
  }
}
