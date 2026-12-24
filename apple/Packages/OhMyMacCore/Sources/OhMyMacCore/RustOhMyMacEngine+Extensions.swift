// 通过 UniFFI 桥接系统扩展盘点、PlugInKit 启停控制与用户级插件移除安全校验接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步扫描本机全部八类系统扩展、传统插件、音频插件与浏览器扩展清单。
  public func scanExtensions() async throws -> ExtensionInventory {
    do {
      return Self.mapExtensionInventory(try await handle.scanExtensions())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 异步切换指定第三方 PlugInKit 扩展的启用或停用状态。
  public func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult {
    do {
      let raw = try await handle.toggleExtension(
        extensionId: extensionID,
        identifier: identifier,
        enabled: enabled
      )
      return Self.mapExtensionToggleResult(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 校验指定扩展条目是否允许通过废纸篓安全移除。
  public func validateRemovableExtension(_ item: ExtensionItem) throws -> Bool {
    do {
      return try handle.validateRemovableExtension(item: Self.toFfiExtensionItem(item))
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 FFI 扩展分类枚举转换为 Swift 领域枚举。
  static func mapExtensionCategory(_ raw: FfiExtensionCategory) -> ExtensionCategory {
    switch raw {
    case .appExtensionAndWidget: .appExtensionAndWidget
    case .spotlightImporter: .spotlightImporter
    case .quickLookPlugin: .quickLookPlugin
    case .preferencePane: .preferencePane
    case .inputMethod: .inputMethod
    case .screenSaver: .screenSaver
    case .audioPlugin: .audioPlugin
    case .browserExtension: .browserExtension
    }
  }

  /// 将 Swift 扩展分类枚举转换为 FFI 枚举。
  static func toFfiExtensionCategory(_ value: ExtensionCategory) -> FfiExtensionCategory {
    switch value {
    case .appExtensionAndWidget: .appExtensionAndWidget
    case .spotlightImporter: .spotlightImporter
    case .quickLookPlugin: .quickLookPlugin
    case .preferencePane: .preferencePane
    case .inputMethod: .inputMethod
    case .screenSaver: .screenSaver
    case .audioPlugin: .audioPlugin
    case .browserExtension: .browserExtension
    }
  }

  /// 将 FFI 扩展作用域枚举转换为 Swift 领域枚举。
  static func mapExtensionScope(_ raw: FfiExtensionScope) -> ExtensionScope {
    switch raw {
    case .user: .user
    case .system: .system
    case .appleBuiltIn: .appleBuiltIn
    }
  }

  /// 将 Swift 扩展作用域枚举转换为 FFI 枚举。
  static func toFfiExtensionScope(_ value: ExtensionScope) -> FfiExtensionScope {
    switch value {
    case .user: .user
    case .system: .system
    case .appleBuiltIn: .appleBuiltIn
    }
  }

  /// 将 FFI 扩展条目记录转换为 Swift 领域模型。
  static func mapExtensionItem(_ raw: FfiExtensionItem) -> ExtensionItem {
    ExtensionItem(
      id: raw.id,
      name: raw.name,
      identifier: raw.identifier,
      category: mapExtensionCategory(raw.category),
      scope: mapExtensionScope(raw.scope),
      path: raw.path,
      hostAppName: raw.hostAppName,
      hostBundleID: raw.hostBundleId,
      browserName: raw.browserName,
      version: raw.version,
      sizeBytes: raw.sizeBytes,
      isEnabled: raw.isEnabled,
      canToggle: raw.canToggle,
      canRemove: raw.canRemove,
      isProtected: raw.isProtected,
      protectionReason: raw.protectionReason,
      extensionPoint: raw.extensionPoint
    )
  }

  /// 将 Swift 扩展条目转换为 FFI 传输记录。
  static func toFfiExtensionItem(_ value: ExtensionItem) -> FfiExtensionItem {
    FfiExtensionItem(
      id: value.id,
      name: value.name,
      identifier: value.identifier,
      category: toFfiExtensionCategory(value.category),
      scope: toFfiExtensionScope(value.scope),
      path: value.path,
      hostAppName: value.hostAppName,
      hostBundleId: value.hostBundleID,
      browserName: value.browserName,
      version: value.version,
      sizeBytes: value.sizeBytes,
      isEnabled: value.isEnabled,
      canToggle: value.canToggle,
      canRemove: value.canRemove,
      isProtected: value.isProtected,
      protectionReason: value.protectionReason,
      extensionPoint: value.extensionPoint
    )
  }

  /// 将 FFI 扩展汇总清单记录转换为 Swift 领域清单。
  static func mapExtensionInventory(_ raw: FfiExtensionInventory) -> ExtensionInventory {
    ExtensionInventory(
      items: raw.items.map(mapExtensionItem),
      totalSizeBytes: raw.totalSizeBytes,
      enabledCount: raw.enabledCount,
      removableCount: raw.removableCount,
      warnings: raw.warnings,
      scannedAtEpochSecs: raw.scannedAtEpochSecs
    )
  }

  /// 将 FFI 扩展状态切换回执记录转换为 Swift 模型。
  static func mapExtensionToggleResult(_ raw: FfiExtensionToggleResult) -> ExtensionToggleResult {
    ExtensionToggleResult(
      extensionID: raw.extensionId,
      identifier: raw.identifier,
      enabled: raw.enabled,
      succeeded: raw.succeeded,
      message: raw.message
    )
  }
}
