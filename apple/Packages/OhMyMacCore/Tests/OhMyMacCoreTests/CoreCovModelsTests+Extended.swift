// 覆盖 TCC 审计、守护告警、实时防护、持久化、清单、指标、云盘、邮箱、屏幕清洁与 AI 领域模型。

import CoreGraphics
import Foundation
import Testing

@testable import OhMyMacCore

/// 验证第三批跨模块领域模型的属性推导、编解码钳制、脱敏错误与投影计算逻辑。
@Suite("Coverage: Extended Domain Models")
struct CoreCovModelsExtendedTests {
  /// 验证全局 TCC 审计风险等级、遗留孤立项、签名风险与受限数据库派生属性。
  @Test("TccGlobalAuditModels covers risk sorting, orphan/signature flags, and restriction states")
  func tccGlobalAuditModelsProperties() {
    for risk in TccPermissionRiskLevel.allCases {
      #expect(risk.id == risk.rawValue)
      #expect(!risk.displayName.isEmpty)
      #expect(!risk.systemImage.isEmpty)
    }
    #expect(TccPermissionRiskLevel.critical.sortPriority < TccPermissionRiskLevel.high.sortPriority)
    #expect(TccPermissionRiskLevel.high.sortPriority < TccPermissionRiskLevel.standard.sortPriority)
    for cType in TccClientType.allCases {
      #expect(!cType.displayName.isEmpty)
    }

    let revokable = TccAuditEntry(
      clientBundleID: "com.third.app", clientDisplayName: "Third", service: "kTCCServiceCamera",
      tccutilServiceName: "Camera", serviceDisplayName: "Camera", symbolName: "camera",
      allowed: true, scope: .user, riskLevel: .high, settingsURL: nil, isInstalled: false,
      codeSignStatus: .brokenSignature, isAppleSystemApp: false, canRevokeViaTccutil: true
    )
    let settingsOnly = TccAuditEntry(
      clientBundleID: "com.third.app", clientDisplayName: "Third",
      service: "kTCCServiceSystemPolicyAllFiles", tccutilServiceName: nil,
      serviceDisplayName: "FDA", symbolName: "lock", allowed: true, scope: .system,
      riskLevel: .critical, settingsURL: nil, isInstalled: true, codeSignStatus: .unsigned,
      isAppleSystemApp: false, canRevokeViaTccutil: false
    )
    #expect(revokable.isLeftoverOrphan)
    #expect(revokable.isUnsignedOrBrokenSignature)
    #expect(!settingsOnly.isLeftoverOrphan)
    #expect(settingsOnly.isUnsignedOrBrokenSignature)

    let appSummary = TccAppPermissionSummary(
      clientBundleID: "com.third.app", displayName: "Third",
      entries: [revokable, settingsOnly], allowedCount: 2, criticalCount: 1,
      isInstalled: true, codeSignStatus: .unsigned, isAppleSystemApp: false,
      isUnsignedOrBrokenSignature: true, hasHighRiskCombo: true
    )
    #expect(appSummary.id == "com.third.app")
    #expect(appSummary.revokableEntries.count == 1)
    #expect(appSummary.systemSettingsOnlyEntries.count == 1)
    #expect(appSummary.isHighRiskApp)

    let svcGroup = TccServicePermissionGroup(
      service: "kTCCServiceCamera", displayName: "Camera", symbolName: "camera",
      riskLevel: .high, settingsURL: nil, entries: [revokable], allowedCount: 1, orphanCount: 1
    )
    #expect(svcGroup.id == "kTCCServiceCamera")

    let partial = TccGlobalAuditReport(userDBRestricted: true, systemDBRestricted: false)
    let full = TccGlobalAuditReport(userDBRestricted: true, systemDBRestricted: true)
    #expect(partial.isPartiallyRestricted && !partial.isFullyRestricted)
    #expect(full.isPartiallyRestricted && full.isFullyRestricted)
  }

  /// 验证后台守护告警、无响应进程键解析、只读计划任务解码钳制与实时防护/持久化/清单模型。
  @Test("Daemon, RealtimeProtection, Persistence, Manifest, and SystemMetrics models")
  func daemonRealtimePersistenceManifestAndMetricsModels() throws {
    for kind in HealthAlertKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.systemImage.isEmpty)
    }
    for sev in HealthAlertSeverity.allCases { #expect(!sev.displayName.isEmpty) }
    for sk in ScheduledTaskKind.allCases {
      #expect(sk.id == sk.rawValue)
      #expect(!sk.displayName.isEmpty)
      #expect(!sk.detailHint.isEmpty)
    }
    for freq in ScheduleFrequency.allCases {
      #expect(freq.id == freq.rawValue)
      #expect(!freq.displayName.isEmpty)
      #expect((freq == .off) == (freq.intervalSecs == nil))
    }

    let hungValid = HealthAlertEvent(
      id: "h1", kind: .hungApplication, severity: .warning, title: "Hung", detail: "d",
      subjectKey: "hung:4242:BadApp", actionLabel: "Quit", targetSection: "performance",
      createdAtEpochSecs: 100
    )
    #expect(hungValid.parsedHungAppTarget?.pid == 4242)
    #expect(hungValid.parsedHungAppTarget?.name == "BadApp")
    #expect(hungValid.navigationTarget != nil)

    let hungBad = HealthAlertEvent(
      id: "h2", kind: .hungApplication, severity: .warning, title: "Hung", detail: "d",
      subjectKey: "hung:0:", actionLabel: "Quit", targetSection: "unknown_section",
      createdAtEpochSecs: 100
    )
    #expect(hungBad.parsedHungAppTarget == nil)

    let tamperedJSON = """
      {"id":"r1","kind":"smart_care_silent_scan","enabled":true,"frequency":"daily","preferredHour":99,"readOnlyEnforced":false}
      """
    let decodedRule = try JSONDecoder().decode(
      ScheduledTaskRule.self, from: Data(tamperedJSON.utf8)
    )
    #expect(decodedRule.preferredHour == 23)
    #expect(decodedRule.readOnlyEnforced)

    let runRes = ScheduledTaskRunResult(
      ruleID: "r1", kind: .smartCareSilentScan, startedAtEpochSecs: 10, finishedAtEpochSecs: 12,
      status: "succeeded", summary: "ok"
    )
    #expect(runRes.id == "r1:10")
    let cleanupRes = TrashLeftoverCleanupResult(
      offerID: "o1", appName: "App", removedCount: 1, reclaimedBytes: 10, skippedOrFailedCount: 0
    )
    #expect(cleanupRes.offerID == "o1")

    for pFreq in PeriodicScanFrequency.allCases {
      #expect(pFreq.id == pFreq.rawValue)
      #expect(!pFreq.displayName.isEmpty)
    }
    for src in RealtimeAlertSource.allCases {
      #expect(src.id == src.rawValue)
      #expect(!src.displayName.isEmpty)
    }
    let threat = MalwareThreat(
      id: "t1", ruleID: "r1", ruleName: "Rule", family: "Fam", severity: .medium,
      layer: .heuristicScript, filePath: "/tmp/a.sh", sha256Hex: "aa", description: "desc"
    )
    let rtAlert = RealtimeMalwareAlert(
      id: "rt1", threat: threat, source: .fsEventsRealtime, detectedAtEpochSecs: 1
    )
    #expect(rtAlert.isActive)
    let rtAck = RealtimeMalwareAlert(
      id: "rt2", threat: threat, source: .periodicIncremental, detectedAtEpochSecs: 1,
      acknowledged: true
    )
    #expect(!rtAck.isActive)

    for mod in ActivityModule.allCases {
      #expect(mod.id == mod.rawValue)
      #expect(!mod.displayName.isEmpty)
    }
    for st in ActivityStatus.allCases {
      #expect(st.id == st.rawValue)
      #expect(!st.displayName.isEmpty)
    }
    for scope in IgnoreScope.allCases {
      #expect(scope.id == scope.rawValue)
      #expect(!scope.displayName.isEmpty)
    }
    for matchKind in IgnoreMatchKind.allCases {
      #expect(matchKind.id == matchKind.rawValue)
      #expect(!matchKind.displayName.isEmpty)
    }
    let modTot = ModuleActivityTotal(module: .cleanup, eventCount: 2, reclaimedBytes: 100)
    #expect(modTot.id == .cleanup)

    let masEntry = OhMyMacManifest.MasAppEntry(appID: nil, name: "Pages", bundleID: nil)
    #expect(masEntry.id == "mas:Pages")
    let topProc = TopConsumerEntry(pid: 99, name: "swift", cpuPercent: 12.5, memoryBytes: 1024)
    #expect(topProc.id == 99)
  }

  /// 验证本地云盘、屏幕清洁模式、第三方云盘与邮箱模型的枚举、错误脱敏及投影行为。
  @Test("CloudStorage, ScreenCleaning, RemoteCloud, and MailCleanup models cover edge cases")
  func cloudScreenRemoteCloudAndMailModels() {
    for provider in CloudProviderKind.allCases {
      #expect(provider.id == provider.rawValue)
      #expect(!provider.displayName.isEmpty)
      #expect(!provider.systemImage.isEmpty)
      #expect(provider.supportsSafeEviction == (provider == .iCloudDrive))
    }
    let dlCloud = CloudStorageItem(
      id: "c1", provider: .iCloudDrive, displayName: "a.pdf", path: "/tmp/a.pdf",
      relativePath: "a.pdf", logicalBytes: 100, physicalBytes: 100, isDataless: false,
      supportsSafeEviction: true
    )
    let datalessCloud = CloudStorageItem(
      id: "c2", provider: .iCloudDrive, displayName: "b.pdf", path: "/tmp/b.pdf",
      relativePath: "b.pdf", logicalBytes: 100, physicalBytes: 0, isDataless: true,
      supportsSafeEviction: true
    )
    #expect(dlCloud.canSafelyEvict)
    #expect(!datalessCloud.canSafelyEvict)
    let summary = CloudProviderSummary(
      provider: .iCloudDrive, displayName: "iCloud", mountPath: "/tmp/icloud"
    )
    #expect(summary.id == "/tmp/icloud")
    let allBlockReasons: [CloudEvictBlockReason] = [
      .invalidPath, .protectedPath, .outsideICloudDrive, .symlinkDetected, .missingFile,
      .notRegularFile, .notUbiquitousItem, .notUploaded, .currentlyUploading,
      .currentlyDownloading, .unresolvedConflicts, .uploadingError("err"),
      .alreadyEvicted, .statusProbeFailed("probe"),
    ]
    for reason in allBlockReasons {
      #expect(!reason.localizedDescription.isEmpty)
    }
    #expect(CloudEvictionSafetyCheck(path: "/p", canEvict: true).id == "/p")
    #expect(CloudEvictItemOutcome(path: "/p", succeeded: true).id == "/p")
    #expect(CloudTrashItemOutcome(path: "/p", succeeded: true).id == "/p")

    for preset in ScreenCleaningDurationPreset.allCases {
      #expect(preset.id == preset.rawValue)
      #expect(preset.durationSecs == preset.rawValue)
      #expect(!preset.displayName.isEmpty)
    }
    let permOK = ScreenCleaningPermissionStatus(
      accessibilityGranted: true, inputMonitoringGranted: true
    )
    let permNo = ScreenCleaningPermissionStatus(
      accessibilityGranted: true, inputMonitoringGranted: false
    )
    #expect(permOK.canInterceptInput && !permNo.canInterceptInput)
    let endReasons: [ScreenCleaningEndReason] = [
      .countdownExpired, .holdEscapeUnlocked, .failsafeTriggered,
      .tapDisabledBySystem, .manualCancelled, .permissionDenied,
    ]
    for r in endReasons { #expect(!r.localizedDescription.isEmpty) }
    let snap = ScreenCleaningSessionSnapshot(
      durationSecs: 0, remainingSecs: 65, escapeHoldProgress: 1.5, displayCount: 0,
      isEventTapActive: true
    )
    #expect(snap.durationSecs == 1)
    #expect(snap.remainingSecs == 1)
    #expect(snap.formattedRemainingTime == "00:01")
    #expect(snap.escapeHoldPercent == 100)
    for err in [
      ScreenCleaningError.permissionDenied, .eventTapCreationFailed, .alreadyActive,
    ] {
      #expect(err.errorDescription?.isEmpty == false)
    }
  }

  /// 验证第三方云盘与邮箱清理领域模型的枚举、饱和算术及自脱敏错误描述。
  @Test("RemoteCloudModels and MailCleanupModels cover providers, math saturation, and errors")
  func remoteCloudAndMailModels() {
    for prov in RemoteCloudProvider.allCases {
      #expect(prov.id == prov.rawValue)
      #expect(!prov.slug.isEmpty)
      #expect(!prov.displayName.isEmpty)
      #expect(!prov.systemImage.isEmpty)
      #expect(!prov.officialClientIDPlistKey.isEmpty)
      #expect(prov.supportsServerRevocation == (prov != .oneDrive))
    }
    for mode in [RemoteCloudAuthMode.official, .byo, .unconfigured] {
      #expect(!mode.badgeTitle.isEmpty)
    }
    for kind in [RemoteCloudDuplicateMatchKind.contentHash, .nameAndSize] {
      #expect(!kind.badgeTitle.isEmpty)
    }
    let zeroQuota = RemoteCloudQuota(provider: .dropbox, usedBytes: 100, totalBytes: 0)
    let halfQuota = RemoteCloudQuota(provider: .dropbox, usedBytes: 50, totalBytes: 100)
    #expect(zeroQuota.usageFraction == 0)
    #expect(halfQuota.usageFraction == 0.5)
    #expect(RemoteCloudMath.saturatingAdd(UInt64.max, 1) == UInt64.max)
    #expect(RemoteCloudMath.saturatingAdd(UInt32.max, 1) == UInt32.max)
    #expect(RemoteCloudMath.saturatingMultiply(UInt64.max, 2) == UInt64.max)

    let rcErrors: [RemoteCloudError] = [
      .clientIDNotConfigured(.googleDrive), .invalidClientID("bad"),
      .invalidEndpointURL("http://x"), .invalidRemoteFileID("../x"),
      .invalidCallbackState, .authorizationDenied("denied"), .authorizationCancelled,
      .notConnected(.oneDrive), .tokenRefreshUnavailable(.dropbox),
      .redirectBlocked("http://evil"), .responseTooLarge(10 * 1_024 * 1_024),
      .loopbackListenerFailed("port"), .httpFailure(500, "err"),
      .keychainFailure(-25_300), .networkFailure("offline"), .invalidResponse("bad json"),
    ]
    for err in rcErrors {
      #expect(!err.description.isEmpty)
      #expect(!err.debugDescription.isEmpty)
    }

    for mp in MailProviderPresetKind.allCases {
      #expect(mp.id == mp.rawValue)
      #expect(!mp.displayName.isEmpty)
      #expect(!mp.systemImage.isEmpty)
      #expect(!mp.defaultArchiveMailbox.isEmpty)
      #expect(!mp.defaultTrashMailbox.isEmpty)
      #expect(!mp.localizedAppPasswordHelpHint.isEmpty)
    }
    for auth in [MailAuthKind.imapPassword, .gmailXOAuth2Byo] {
      #expect(!auth.badgeTitle.isEmpty)
    }
    for mc in MailCategory.allCases {
      #expect(mc.id == mc.rawValue)
      #expect(!mc.displayName.isEmpty)
      #expect(!mc.systemImage.isEmpty)
    }
    #expect(MailMath.saturatingAdd(UInt64.max, 5) == UInt64.max)
    #expect(MailMath.saturatingAdd(UInt32.max, 5) == UInt32.max)
    let mailErrors: [MailCleanupError] = [
      .invalidConfig("bad"), .missingCredential("no key"), .keychainFailure(-25_300),
      .accountNotFound("a1"), .imapConnectionFailed("tls"), .imapAuthFailed("auth"),
      .imapProtocolError("proto"), .unsubscribeNotOneClick, .unsubscribeSSRFBlocked("127.0.0.1"),
      .redirectBlocked("http://x"), .responseTooLarge(1024), .unsubscribeHTTPFailed(503),
    ]
    for err in mailErrors {
      #expect(!err.description.isEmpty)
      #expect(!err.debugDescription.isEmpty)
    }
  }

  /// 验证 AI 复核域、结论置信度钳制与解码、提供商配置规整和错误输出脱敏逻辑。
  @Test("AIReviewModels and AIProviderModels cover clamping, normalization, and error redaction")
  func aiReviewAndProviderModels() throws {
    for domain in AIReviewDomain.allCases {
      #expect(domain.id == domain.rawValue)
      #expect(!domain.displayName.isEmpty)
    }
    for kind in AIReviewVerdictKind.allCases {
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.shortBadgeLabel.isEmpty)
      #expect(!kind.systemImage.isEmpty)
      #expect(kind.isSafeForAutoSelection == (kind == .safeToProceed))
    }

    let input = AIReviewItemInput(
      id: "i1", title: "Photo", thumbnailJPEGData: Data([0xFF, 0xD8])
    )
    #expect(input.strippingThumbnail().thumbnailJPEGData == nil)

    #expect(AIReviewVerdict.clampConfidence(.nan) == 0.5)
    #expect(AIReviewVerdict.clampConfidence(.infinity) == 0.5)
    #expect(AIReviewVerdict.clampConfidence(85.0) == 0.85)
    #expect(AIReviewVerdict.clampConfidence(-1.0) == 0.0)
    #expect(AIReviewVerdict.clampConfidence(1.5) == 1.0)

    let verdict = AIReviewVerdict(
      itemID: "v1", verdict: .safeToProceed, confidence: 92.0, summary: "ok", rationale: "r",
      suggestedAction: "clean", provider: .openAIAPI, modelID: "gpt-5.4-mini",
      reviewedAtEpochSecs: 100
    )
    #expect(verdict.id == "v1")
    #expect(verdict.confidencePercent == 92)
    let encoded = try JSONEncoder().encode(verdict)
    let decoded = try JSONDecoder().decode(AIReviewVerdict.self, from: encoded)
    #expect(decoded.confidence == 0.92)

    let sessionRec = AIReviewSessionRecord(
      domain: .deepCleanup, itemCount: 2, safeCount: 1, cautionCount: 1, keepCount: 0,
      suspiciousCount: 0, provider: .googleAIStudio, modelID: "gemini-2.5-flash",
      summary: "done", reviewedAtEpochSecs: 10
    )
    #expect(!sessionRec.id.isEmpty)

    let aiErrors: [AIReviewError] = [
      .notConfigured(.openAIAPI), .invalidEndpoint("http://x"), .invalidAPIKey,
      .oauthFailed("f"), .oauthCancelled, .oauthPortInUse(8080),
      .codexAuthImportFailed("bad"), .httpError(statusCode: 500, message: "err"),
      .networkFailure("net"), .invalidResponse("bad"), .responseTooLarge(1_024),
      .redirectBlocked("redir"), .rateLimited("429"),
    ]
    for err in aiErrors {
      #expect(err.errorDescription?.isEmpty == false)
      #expect(!err.description.isEmpty)
      #expect(!err.debugDescription.isEmpty)
    }
  }

  /// 验证 AI 提供商预设目录、输出语言模式、配置规整持久化与认证状态派生。
  @Test("AIProviderModels covers presets, config normalization, persistence, and auth readiness")
  func aiProviderModelsAndConfigStores() throws {
    for prov in AIProviderKind.allCases {
      #expect(prov.id == prov.rawValue)
      #expect(!prov.displayName.isEmpty)
      #expect(!prov.subtitle.isEmpty)
      #expect(!prov.defaultModelID.isEmpty)
      #expect(prov.supportsVisionThumbnails)
      #expect(!prov.presetModels.isEmpty)
    }
    for lang in AIResponseLanguageMode.allCases {
      #expect(lang.id == lang.rawValue)
      #expect(!lang.displayName.isEmpty)
      #expect(!lang.resolvedLanguageCode.isEmpty)
      _ = lang.resolvedAppLanguage
    }

    var cfg = AIProviderConfig(
      openAIAPIBaseURL: "  https://api.openai.com///  ",
      openAIAPIModel: "   ",
      maxBatchSize: 999
    )
    cfg.setSelectedModel("  ", for: .openAIAPI)
    cfg.setSelectedModel("gpt-5.4", for: .openAICodexOAuth)
    cfg.setSelectedModel("gemini-2.5-pro", for: .googleAIStudio)
    let normalized = cfg.normalized()
    #expect(normalized.openAIAPIBaseURL == "https://api.openai.com")
    #expect(normalized.selectedModel(for: .openAIAPI) == AIProviderKind.openAIAPI.defaultModelID)
    #expect(normalized.maxBatchSize == AIProviderConfig.maxAllowedBatchSize)

    let memStore = InMemoryAIProviderConfigStore(initialConfig: cfg)
    memStore.save(normalized)
    #expect(memStore.load() == normalized)

    let suite = "dev.ohmymac.cov.ai.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let udStore = UserDefaultsAIProviderConfigStore(userDefaults: defaults)
    #expect(udStore.load() == AIProviderConfig())
    udStore.save(normalized)
    #expect(udStore.load() == normalized)

    #expect(!AIProviderAuthStatus.unconfigured.isReady)
    #expect(!AIProviderAuthStatus.oauthExpired(accountEmail: "a@b.com").isReady)
    #expect(
      AIProviderAuthStatus.apiKeyConfigured(maskedHint: "sk-...12", updatedAtEpochSecs: 1).isReady
    )
    #expect(
      AIProviderAuthStatus.oauthConnected(
        accountEmail: "a@b.com", accountID: "id", expiresAtEpochSecs: 999
      ).isReady
    )

    let conn = AIConnectionTestResult(
      provider: .openAIAPI, modelID: "gpt-5.4-mini", succeeded: true, latencyMillis: -10,
      message: "ok", testedAtEpochSecs: 1
    )
    #expect(conn.latencyMillis == 0)
  }
}
