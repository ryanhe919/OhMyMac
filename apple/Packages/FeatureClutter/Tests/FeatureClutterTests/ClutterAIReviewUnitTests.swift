// 验证杂乱整理模块的相似图片缩略图隐私边界、主图不可选中护栏以及下载/大旧/AI 杂乱安全勾选不变量。

import CoreGraphics
import Foundation
import ImageIO
import OhMyMacCore
import OhMyMacUI
import Testing
import UniformTypeIdentifiers

@testable import FeatureClutter

/// 返回按条目 ID 定制结论的杂乱整理测试用 AI 复核服务桩。
private struct FixedClutterAIReviewService: AIReviewServicing, Sendable {
  let verdictsByID: [String: AIReviewVerdictKind]

  /// 按预设映射生成杂乱整理条目的 AI 审核批次结论。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let modelID = config.selectedModel(for: config.activeProvider)
    let usedThumbs = items.contains { $0.thumbnailJPEGData != nil }
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: verdictsByID[item.id] ?? .uncertain,
        confidence: 0.91,
        summary: "Summary for \(item.title)",
        rationale: "Rationale for \(item.title)",
        suggestedAction: "Action for \(item.title)",
        provider: config.activeProvider,
        modelID: modelID,
        reviewedAtEpochSecs: 1_700_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(items.count) items",
      provider: config.activeProvider,
      modelID: modelID,
      usedThumbnails: usedThumbs,
      reviewedAtEpochSecs: 1_700_000_000
    )
  }

  /// 返回测试用默认模型目录。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    [provider.defaultModelID]
  }

  /// 返回测试用连通性成功结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: provider.defaultModelID,
      succeeded: true,
      latencyMillis: 11,
      message: "OK",
      testedAtEpochSecs: 1_700_000_000
    )
  }
}

/// 覆盖杂乱整理相似图片隐私边界与各类杂乱文件安全勾选不变量的单元测试套件。
@MainActor
@Suite("Unit: FeatureClutter AI Review")
struct ClutterAIReviewUnitTests {
  /// 构造注入定制复核服务桩的测试用 AI 协调器。
  private func makeCoordinator(
    verdictsByID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let configStore = InMemoryAIProviderConfigStore()
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-clutter-123456", updatedAtEpochSecs: 1)
    ])
    let oauth = OpenAICodexOAuthClient(credentialStore: credStore)
    let service = FixedClutterAIReviewService(verdictsByID: verdictsByID)
    return AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credStore,
      codexOAuthClient: oauth,
      service: service,
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 在临时目录写入可被 ImageIO 解码的合成 PNG 图片文件用于缩略图隐私边界测试。
  private func writeSyntheticPNG(to url: URL) throws {
    let width = 32
    let height = 32
    var pixels = [UInt8](repeating: 180, count: width * height * 4)
    for idx in stride(from: 3, to: pixels.count, by: 4) {
      pixels[idx] = 255
    }
    let data = Data(pixels)
    let provider = try #require(CGDataProvider(data: data as CFData))
    let image = try #require(
      CGImage(
        width: width,
        height: height,
        bitsPerComponent: 8,
        bitsPerPixel: 32,
        bytesPerRow: width * 4,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
        provider: provider,
        decode: nil,
        shouldInterpolate: false,
        intent: .defaultIntent
      )
    )
    let destination = try #require(
      CGImageDestinationCreateWithURL(
        url as CFURL,
        UTType.png.identifier as CFString,
        1,
        nil
      )
    )
    CGImageDestinationAddImage(destination, image, nil)
    #expect(CGImageDestinationFinalize(destination))
  }

  /// 验证相似照片默认仅传元数据、开启缩略图授权时严格限制每批最多六张 JPEG 缩略图。
  @Test("Similar images default to metadata-only and cap opt-in thumbnails at 6 per batch")
  func similarImagesPrivacyBoundaryAndThumbnailCap() async throws {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-clutter-ai-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    var photos: [SimilarPhotoItem] = []
    for idx in 0..<8 {
      let fileURL = tempDir.appendingPathComponent("photo-\(idx).png")
      try writeSyntheticPNG(to: fileURL)
      photos.append(
        SimilarPhotoItem(
          id: "photo-\(idx)",
          path: fileURL.path,
          fileName: "photo-\(idx).png",
          sizeBytes: UInt64(100_000 + idx * 1000),
          width: 32,
          height: 32,
          modifiedEpochSecs: 1_700_000_000,
          sharpnessScore: 80.0 - Double(idx),
          exifScore: 90,
          qualityScore: 95.0 - Double(idx),
          isGroupPrimary: idx == 0,
          distanceFromPrimary: idx == 0 ? 0 : 0.15,
          format: "PNG",
          isProtected: false
        )
      )
    }
    let group = SimilarPhotoGroup(
      id: "sim-group-1",
      photos: photos,
      primaryPhotoID: "photo-0",
      reclaimableBytes: 700_000,
      averageSimilarity: 0.92
    )

    let metadataOnlyInputs = await ClutterAIReviewSupport.makeSimilarGroupInputs(
      from: group,
      allowThumbnails: false
    )
    #expect(metadataOnlyInputs.count == 8)
    #expect(metadataOnlyInputs.allSatisfy { $0.thumbnailJPEGData == nil })
    #expect(metadataOnlyInputs[0].metadata["is_group_primary"] == "true")
    #expect(metadataOnlyInputs[0].metadata["sharpness_score"] == "80.00")

    let visionInputs = await ClutterAIReviewSupport.makeSimilarGroupInputs(
      from: group,
      allowThumbnails: true
    )
    #expect(visionInputs.count == 8)
    let attachedCount = visionInputs.filter { $0.thumbnailJPEGData != nil }.count
    #expect(attachedCount == ClutterAIReviewSupport.maxThumbnailsPerBatch)
    #expect(
      visionInputs.allSatisfy {
        ($0.thumbnailJPEGData?.count ?? 0) <= AIImageThumbnailEncoder.maxOutputJPEGBytes
      }
    )
  }

  /// 构造相似照片 AI 安全勾选护栏测试所需的四张照片夹具分组。
  private func makeSimilarGuardTestGroup() -> SimilarPhotoGroup {
    let primary = SimilarPhotoItem(
      id: "p-primary", path: "/Users/dev/Pictures/IMG_001.jpg", fileName: "IMG_001.jpg",
      sizeBytes: 3_000_000, width: 4000, height: 3000, modifiedEpochSecs: 1_700_000_000,
      sharpnessScore: 92.0, exifScore: 100, qualityScore: 98.0, isGroupPrimary: true,
      distanceFromPrimary: 0, format: "JPEG", isProtected: false
    )
    let redundantSafe = SimilarPhotoItem(
      id: "p-redundant-safe", path: "/Users/dev/Pictures/IMG_002.jpg", fileName: "IMG_002.jpg",
      sizeBytes: 2_500_000, width: 4000, height: 3000, modifiedEpochSecs: 1_700_000_010,
      sharpnessScore: 60.0, exifScore: 80, qualityScore: 70.0, isGroupPrimary: false,
      distanceFromPrimary: 0.12, format: "JPEG", isProtected: false
    )
    let redundantProtected = SimilarPhotoItem(
      id: "p-redundant-protected", path: "/Users/dev/Pictures/IMG_003.jpg", fileName: "IMG_003.jpg",
      sizeBytes: 2_200_000, width: 4000, height: 3000, modifiedEpochSecs: 1_700_000_020,
      sharpnessScore: 55.0, exifScore: 80, qualityScore: 65.0, isGroupPrimary: false,
      distanceFromPrimary: 0.14, format: "JPEG", isProtected: true
    )
    let redundantKeep = SimilarPhotoItem(
      id: "p-redundant-keep", path: "/Users/dev/Pictures/IMG_004.jpg", fileName: "IMG_004.jpg",
      sizeBytes: 2_800_000, width: 4000, height: 3000, modifiedEpochSecs: 1_700_000_030,
      sharpnessScore: 78.0, exifScore: 90, qualityScore: 82.0, isGroupPrimary: false,
      distanceFromPrimary: 0.10, format: "JPEG", isProtected: false
    )
    return SimilarPhotoGroup(
      id: "sim-guard-group",
      photos: [primary, redundantSafe, redundantProtected, redundantKeep],
      primaryPhotoID: primary.id,
      reclaimableBytes: 5_300_000,
      averageSimilarity: 0.95
    )
  }

  /// 验证相似照片 AI 安全勾选绝不选中推荐主图或受保护照片且始终保证每组至少留一张。
  @Test("Similar images AI safe selection never selects group primary or protected photos")
  func similarImagesSafeSelectionGuardrails() async {
    let group = makeSimilarGuardTestGroup()
    let similarReport = SimilarImagesReport(
      scannedRoots: ["/Users/dev/Pictures"],
      totalImagesScanned: 4,
      groups: [group],
      totalReclaimableBytes: 5_300_000
    )
    let store = ClutterStore(
      engine: MockOhMyMacEngine(),
      initialSimilarReport: similarReport,
      mutationBus: WorkspaceMutationBus()
    )

    let coordinator = makeCoordinator(verdictsByID: [
      "p-primary": .safeToProceed,
      "p-redundant-safe": .safeToProceed,
      "p-redundant-protected": .safeToProceed,
      "p-redundant-keep": .recommendKeep,
    ])
    let inputs = await ClutterAIReviewSupport.makeSimilarGroupInputs(
      from: group,
      allowThumbnails: false
    )
    _ = await coordinator.review(domain: .clutterSimilarImages, items: inputs)
    let aiSafe = coordinator.safeItemIDs(
      among: group.photos.map(\.id),
      in: .clutterSimilarImages
    )
    let added = store.applyAISafeSimilarPhotoSelection(safeIDs: aiSafe, in: [group])

    #expect(added == 1)
    #expect(store.similarState.selectedPhotoIDs == ["p-redundant-safe"])
  }

  /// 构造包含跨标签主副本锁、受保护下载与 CLI 托管 AI 模型的杂乱整理测试报告。
  private func makeClutterGuardrailReport() -> ClutterScanReport {
    let dupPrimary = CleanupItem(
      id: "dup-p",
      category: .duplicateFiles,
      subcategory: "Duplicate",
      title: "Model.gguf",
      targetPath: "/Users/dev/Downloads/Model.gguf",
      resourceID: "dup-p",
      sizeBytes: 500_000_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Primary",
      groupID: "dup-g1",
      isGroupPrimary: true
    )
    let dupRedundant = CleanupItem(
      id: "dup-r",
      category: .duplicateFiles,
      subcategory: "Duplicate",
      title: "Model copy.gguf",
      targetPath: "/Users/dev/Desktop/Model copy.gguf",
      resourceID: "dup-r",
      sizeBytes: 500_000_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Duplicate",
      groupID: "dup-g1",
      isGroupPrimary: false
    )
    let dlSafe = DownloadClutterItem(
      id: "dl-safe",
      title: "Installer.dmg",
      path: "/Users/dev/Downloads/Installer.dmg",
      sizeBytes: 120_000_000,
      sourceKind: .safari,
      sourceLabel: "Safari",
      whereFromURL: "https://downloads.example.com/app.dmg?token=secret123",
      itemKind: .installer,
      inactiveDays: 90,
      isProtected: false
    )
    let dlLockedByDup = DownloadClutterItem(
      id: "dl-locked",
      title: "Model.gguf",
      path: "/Users/dev/Downloads/Model.gguf",
      sizeBytes: 500_000_000,
      sourceKind: .chrome,
      sourceLabel: "Chrome",
      itemKind: .other,
      isProtected: false
    )
    let dlProtected = DownloadClutterItem(
      id: "dl-prot",
      title: "SystemPkg.pkg",
      path: "/Users/dev/Downloads/SystemPkg.pkg",
      sizeBytes: 80_000_000,
      sourceKind: .directOrUnknown,
      sourceLabel: "Direct",
      itemKind: .installer,
      isProtected: true
    )
    let aiCliLocked = CleanupItem(
      id: "ai-ollama",
      category: .aiModelsAndCaches,
      subcategory: "Ollama",
      title: "llama3:8b",
      targetPath: "ollama:llama3:8b",
      resourceID: "ollama:llama3:8b",
      sizeBytes: 4_000_000_000,
      risk: .reviewRequired,
      action: .ollamaModelRemove,
      recommendedSelected: false,
      reason: "CLI managed"
    )
    let aiSafeCache = CleanupItem(
      id: "ai-cache",
      category: .aiModelsAndCaches,
      subcategory: "HuggingFace",
      title: "hf-temp-cache",
      targetPath: "/Users/dev/.cache/huggingface/temp",
      resourceID: "ai-cache",
      sizeBytes: 600_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Rebuildable cache"
    )
    return ClutterScanReport(
      scannedRoots: ["/Users/dev"],
      availableVolumes: [],
      downloads: [dlSafe, dlLockedByDup, dlProtected],
      duplicates: [dupPrimary, dupRedundant],
      largeOldFiles: [],
      aiClutter: [aiCliLocked, aiSafeCache],
      totalReclaimableBytes: 1_220_000_000
    )
  }

  /// 验证下载目录、大旧文件与 AI 杂乱缓存的 AI 安全勾选严守保护位与跨标签主副本锁。
  @Test("Downloads, large/old, and AI clutter AI safe selection respects all locks")
  func clutterFilesSafeSelectionGuardrails() async {
    let report = makeClutterGuardrailReport()
    let dlInput = ClutterAIReviewSupport.makeDownloadItemInput(from: report.downloads[0])
    #expect(dlInput.metadata["download_host"] == "downloads.example.com")
    #expect(!(dlInput.metadata.values.joined().contains("secret123")))

    let store = ClutterStore(
      engine: MockOhMyMacEngine(),
      initialReport: report,
      mutationBus: WorkspaceMutationBus()
    )
    store.clearSelection()

    let coordinator = makeCoordinator(verdictsByID: [
      "dl-safe": .safeToProceed,
      "dl-locked": .safeToProceed,
      "dl-prot": .safeToProceed,
      "dup-p": .safeToProceed,
      "dup-r": .safeToProceed,
      "ai-ollama": .safeToProceed,
      "ai-cache": .safeToProceed,
    ])
    let dlInputs = report.downloads.map(ClutterAIReviewSupport.makeDownloadItemInput(from:))
    let cleanupItems = report.duplicates + report.aiClutter
    let fileInputs = cleanupItems.map(ClutterAIReviewSupport.makeCleanupItemInput(from:))
    _ = await coordinator.review(domain: .clutterFiles, items: dlInputs + fileInputs)

    let safeDownloadIDs = coordinator.safeItemIDs(
      among: report.downloads.map(\.id),
      in: .clutterFiles
    )
    let addedDownloads = store.applyAISafeDownloadSelection(safeIDs: safeDownloadIDs)
    #expect(addedDownloads == 1)
    #expect(store.selectedIDs.contains("dl-safe"))
    #expect(!store.selectedIDs.contains("dl-locked"))
    #expect(!store.selectedIDs.contains("dl-prot"))

    let safeFileIDs = coordinator.safeItemIDs(
      among: cleanupItems.map(\.id),
      in: .clutterFiles
    )
    let addedFiles = store.applyAISafeCleanupSelection(items: cleanupItems, safeIDs: safeFileIDs)
    #expect(addedFiles == 2)
    #expect(store.selectedIDs.contains("dup-r"))
    #expect(store.selectedIDs.contains("ai-cache"))
    #expect(!store.selectedIDs.contains("dup-p"))
    #expect(!store.selectedIDs.contains("ai-ollama"))
  }
}
