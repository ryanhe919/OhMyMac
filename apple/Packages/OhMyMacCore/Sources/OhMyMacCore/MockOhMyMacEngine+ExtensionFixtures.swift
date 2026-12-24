// 为模拟引擎提供贴近真实的八类系统扩展、插件、浏览器扩展样本及启停与安全校验实现。

import Foundation

extension MockOhMyMacEngine {
  /// 构造涵盖应用扩展、Apple 保护扩展、传统插件、音频插件与多浏览器扩展的完整样本清单。
  public static func makeSampleExtensionInventory() -> ExtensionInventory {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let items =
      sampleAppExtensions()
      + sampleSystemPlugins(home: home)
      + sampleAudioPlugins(home: home)
      + sampleBrowserExtensions(home: home)
    return ExtensionInventory.rebuilt(items: items, scannedAtEpochSecs: 1_766_550_000)
  }

  /// 构造第三方与系统内置 Apple 保护的 PlugInKit 应用扩展样本。
  private static func sampleAppExtensions() -> [ExtensionItem] {
    [
      ExtensionItem(
        id: "pluginkit:ru.keepcoder.Telegram.TelegramShare",
        name: "Telegram Share",
        identifier: "ru.keepcoder.Telegram.TelegramShare",
        category: .appExtensionAndWidget,
        scope: .system,
        path: "/Applications/Telegram.app/Contents/PlugIns/TelegramShare.appex",
        hostAppName: "Telegram",
        hostBundleID: "ru.keepcoder.Telegram",
        version: "13.3.0",
        sizeBytes: 3_420_000,
        isEnabled: true,
        canToggle: true,
        canRemove: false,
        isProtected: false,
        protectionReason: "应用扩展嵌入于宿主应用程序包内，请通过停用开关或卸载宿主应用管理",
        extensionPoint: "com.apple.share-services"
      ),
      ExtensionItem(
        id: "pluginkit:com.getdropbox.dropbox.garcon",
        name: "Dropbox Finder Integration",
        identifier: "com.getdropbox.dropbox.garcon",
        category: .appExtensionAndWidget,
        scope: .system,
        path: "/Applications/Dropbox.app/Contents/PlugIns/garcon.appex",
        hostAppName: "Dropbox",
        hostBundleID: "com.getdropbox.dropbox",
        version: "214.4.5217",
        sizeBytes: 5_180_000,
        isEnabled: false,
        canToggle: true,
        canRemove: false,
        isProtected: false,
        protectionReason: "应用扩展嵌入于宿主应用程序包内，请通过停用开关或卸载宿主应用管理",
        extensionPoint: "com.apple.FinderSync"
      ),
      ExtensionItem(
        id: "pluginkit:com.apple.share.Messages.window",
        name: "信息分享扩展",
        identifier: "com.apple.share.Messages.window",
        category: .appExtensionAndWidget,
        scope: .appleBuiltIn,
        path:
          "/System/Library/PrivateFrameworks/ShareKit.framework/Versions/A/PlugIns/ShareMessages.appex",
        hostAppName: "Messages",
        hostBundleID: "com.apple.MobileSMS",
        version: "871",
        sizeBytes: 1_240_000,
        isEnabled: true,
        canToggle: false,
        canRemove: false,
        isProtected: true,
        protectionReason: "macOS 系统内置 Apple 扩展，默认只读保护",
        extensionPoint: "com.apple.share-services"
      ),
    ]
  }

  /// 构造 Spotlight、QuickLook、偏好设置面板、输入法与屏保插件样本。
  private static func sampleSystemPlugins(home: String) -> [ExtensionItem] {
    [
      ExtensionItem(
        id: "spotlight_importer:\(home)/Library/Spotlight/Markdown.mdimporter",
        name: "Markdown Spotlight",
        identifier: "org.demo.mdimporter",
        category: .spotlightImporter,
        scope: .user,
        path: "\(home)/Library/Spotlight/Markdown.mdimporter",
        version: "1.4.2",
        sizeBytes: 2_650_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "Spotlight Importer"
      ),
      ExtensionItem(
        id: "quick_look_plugin:\(home)/Library/QuickLook/QLColorCode.qlgenerator",
        name: "QLColorCode",
        identifier: "org.n8gray.QLColorCode",
        category: .quickLookPlugin,
        scope: .user,
        path: "\(home)/Library/QuickLook/QLColorCode.qlgenerator",
        version: "2.1.0",
        sizeBytes: 4_810_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "Quick Look Generator"
      ),
      ExtensionItem(
        id: "preference_pane:\(home)/Library/PreferencePanes/Hazel.prefPane",
        name: "Hazel",
        identifier: "com.noodlesoft.Hazel",
        category: .preferencePane,
        scope: .user,
        path: "\(home)/Library/PreferencePanes/Hazel.prefPane",
        version: "5.3.4",
        sizeBytes: 18_400_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "System Settings Pane"
      ),
      ExtensionItem(
        id: "preference_pane:/Library/PreferencePanes/WacomTablet.prefPane",
        name: "Wacom Tablet",
        identifier: "com.wacom.settingsPrefPane",
        category: .preferencePane,
        scope: .system,
        path: "/Library/PreferencePanes/WacomTablet.prefPane",
        version: "6.4.8",
        sizeBytes: 24_500_000,
        isEnabled: true,
        canToggle: false,
        canRemove: false,
        isProtected: true,
        protectionReason: "系统级插件位于 /Library，需管理员权限或官方卸载器移除",
        extensionPoint: "System Settings Pane"
      ),
      ExtensionItem(
        id: "input_method:\(home)/Library/Input Methods/Squirrel.app",
        name: "鼠须管 (Squirrel)",
        identifier: "im.rime.inputmethod.Squirrel",
        category: .inputMethod,
        scope: .user,
        path: "\(home)/Library/Input Methods/Squirrel.app",
        version: "1.0.3",
        sizeBytes: 31_200_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "Input Method"
      ),
      ExtensionItem(
        id: "screen_saver:\(home)/Library/Screen Savers/Aerial.saver",
        name: "Aerial",
        identifier: "com.JohnCoates.Aerial",
        category: .screenSaver,
        scope: .user,
        path: "\(home)/Library/Screen Savers/Aerial.saver",
        version: "3.4.1",
        sizeBytes: 42_800_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "Screen Saver"
      ),
    ]
  }

  /// 构造 Audio Unit 与 VST3 用户级音频插件样本。
  private static func sampleAudioPlugins(home: String) -> [ExtensionItem] {
    [
      ExtensionItem(
        id: "audio_plugin:\(home)/Library/Audio/Plug-Ins/Components/ValhallaRoom.component",
        name: "ValhallaRoom",
        identifier: "com.valhalladsp.ValhallaRoom",
        category: .audioPlugin,
        scope: .user,
        path: "\(home)/Library/Audio/Plug-Ins/Components/ValhallaRoom.component",
        version: "2.0.5",
        sizeBytes: 19_600_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "Audio Unit"
      ),
      ExtensionItem(
        id: "audio_plugin:\(home)/Library/Audio/Plug-Ins/VST3/FabFilter Pro-Q 3.vst3",
        name: "FabFilter Pro-Q 3",
        identifier: "com.fabfilter.Pro-Q.3",
        category: .audioPlugin,
        scope: .user,
        path: "\(home)/Library/Audio/Plug-Ins/VST3/FabFilter Pro-Q 3.vst3",
        version: "3.26",
        sizeBytes: 64_500_000,
        isEnabled: true,
        canToggle: false,
        canRemove: true,
        isProtected: false,
        extensionPoint: "VST3"
      ),
    ]
  }

  /// 构造 Safari、Google Chrome 与 Firefox 浏览器扩展样本。
  private static func sampleBrowserExtensions(home: String) -> [ExtensionItem] {
    [
      ExtensionItem(
        id: "safari:com.agilebits.onepassword7.SafariExtension",
        name: "1Password for Safari",
        identifier: "com.agilebits.onepassword7.SafariExtension",
        category: .browserExtension,
        scope: .system,
        path: "/Applications/1Password.app/Contents/PlugIns/1PasswordSafari.appex",
        hostAppName: "1Password",
        hostBundleID: "com.agilebits.onepassword7",
        browserName: "Safari",
        version: "8.10.54",
        sizeBytes: 9_800_000,
        isEnabled: true,
        canToggle: true,
        canRemove: false,
        isProtected: false,
        protectionReason: "应用扩展嵌入于宿主应用程序包内，请通过停用开关或卸载宿主应用管理",
        extensionPoint: "com.apple.Safari.web-extension"
      ),
      ExtensionItem(
        id: "browser:chrome:Default:cjpalhdlnbpafiamejdnhcphjbkeiagm",
        name: "uBlock Origin",
        identifier: "cjpalhdlnbpafiamejdnhcphjbkeiagm",
        category: .browserExtension,
        scope: .user,
        path:
          "\(home)/Library/Application Support/Google/Chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm",
        hostAppName: "Google Chrome",
        browserName: "Google Chrome",
        version: "1.61.2",
        sizeBytes: 14_200_000,
        isEnabled: true,
        canToggle: false,
        canRemove: false,
        isProtected: false,
        protectionReason: "浏览器扩展由浏览器配置托管，请在对应浏览器扩展页卸载或在访达中定位",
        extensionPoint: "Chromium (Default)"
      ),
      ExtensionItem(
        id: "browser:firefox:default-release:addon@darkreader.org",
        name: "Dark Reader",
        identifier: "addon@darkreader.org",
        category: .browserExtension,
        scope: .user,
        path:
          "\(home)/Library/Application Support/Firefox/Profiles/default-release/extensions/addon@darkreader.org.xpi",
        hostAppName: "Firefox",
        browserName: "Firefox",
        version: "4.9.95",
        sizeBytes: 2_150_000,
        isEnabled: true,
        canToggle: false,
        canRemove: false,
        isProtected: false,
        protectionReason: "浏览器扩展由浏览器配置托管，请在对应浏览器扩展页卸载或在访达中定位",
        extensionPoint: "Firefox (default-release)"
      ),
    ]
  }

  /// 模拟异步扫描全机扩展与插件并返回内存中的样本清单。
  public func scanExtensions() async throws -> ExtensionInventory {
    if extensionsSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(extensionsSimulatedDelayMs, 60)))
    }
    if let err = extensionsScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    return stateLock.withLock { mockExtensionInventory }
  }

  /// 模拟校验并切换指定第三方 PlugInKit 扩展的启用状态，阻断 Apple 内置扩展。
  public func toggleExtension(
    extensionID: String,
    identifier: String,
    enabled: Bool
  ) async throws -> ExtensionToggleResult {
    let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty || trimmed != identifier || trimmed.contains(";") || trimmed.contains(" ") {
      throw OhMyMacEngineError.invalidArgument("非法扩展包标识符：\(identifier)")
    }
    if trimmed.lowercased().hasPrefix("com.apple.") {
      throw OhMyMacEngineError.protectedPath("Apple 系统内置扩展默认只读保护，禁止启停：\(identifier)")
    }
    return stateLock.withLock {
      let updated = mockExtensionInventory.items.map { item in
        item.id == extensionID ? item.withEnabled(enabled) : item
      }
      mockExtensionInventory = ExtensionInventory.rebuilt(
        items: updated,
        warnings: mockExtensionInventory.warnings,
        scannedAtEpochSecs: mockExtensionInventory.scannedAtEpochSecs
      )
      return ExtensionToggleResult(
        extensionID: extensionID,
        identifier: trimmed,
        enabled: enabled,
        succeeded: true,
        message: enabled ? "已启用扩展 \(trimmed)" : "已停用扩展 \(trimmed)"
      )
    }
  }

  /// 模拟校验扩展是否满足用户级非受保护插件移除护栏。
  public func validateRemovableExtension(_ item: ExtensionItem) throws -> Bool {
    if item.isProtected || !item.canRemove || item.scope != .user {
      throw OhMyMacEngineError.protectedPath("受保护或非用户级插件禁止直接移除：\(item.path)")
    }
    if item.identifier?.lowercased().hasPrefix("com.apple.") == true
      || item.path.hasPrefix("/System/") || item.path.hasPrefix("/Library/")
      || item.path.contains("..")
    {
      throw OhMyMacEngineError.protectedPath("系统保护或路径遍历被拦截：\(item.path)")
    }
    return try validateRemovablePath(item.path)
  }
}
