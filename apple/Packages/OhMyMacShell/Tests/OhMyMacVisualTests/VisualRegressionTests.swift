// 严格可视化像素回归、主题对比度、双语差异、响应式断点与零抖动验证套件。

import AppKit
import CoreGraphics
import FeatureCleanup
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// 描述单次离屏视觉回归渲染任务的元信息与画布配置。
private struct VisualCaptureSpec {
  let id: String
  let category: String
  let filename: String
  let size: CGSize
  let dark: Bool
  let language: AppLanguage
}

/// 描述响应式窗口断点校验目标的配置项。
private struct ResponsiveBreakpoint {
  let id: String
  let size: CGSize
  let floating: Bool
}

/// 汇总同一测试套件内全部视觉回归指标并持久化结构化 JSON 报告。
@MainActor
private final class VisualRegressionReportAccumulator {
  static let shared = VisualRegressionReportAccumulator()  // 套件级共享的视觉回归指标汇总器

  private var imagesByID: [String: VisualRegressionImageRecord] = [:]
  private var comparisonsByID: [String: VisualRegressionComparisonRecord] = [:]

  /// 登记单幅图像分析记录并更新磁盘报告文件。
  func record(image: VisualRegressionImageRecord, in directory: URL) throws -> URL {
    imagesByID[image.id] = image
    return try flush(to: directory)
  }

  /// 登记双图对比度量记录并更新磁盘报告文件。
  func record(comparison: VisualRegressionComparisonRecord, in directory: URL) throws -> URL {
    comparisonsByID[comparison.id] = comparison
    return try flush(to: directory)
  }

  /// 将当前已收集的全部指标与比对记录按序写出至视觉回归 JSON 报告。
  func flush(to directory: URL) throws -> URL {
    let sortedImages = imagesByID.values.sorted { $0.id < $1.id }
    let sortedComparisons = comparisonsByID.values.sorted { $0.id < $1.id }
    let report = VisualRegressionReport(
      schemaVersion: VisualRegressionAnalyzer.reportSchemaVersion,
      generatedAtISO8601: ISO8601DateFormatter().string(from: Date()),
      totalImages: sortedImages.count,
      totalComparisons: sortedComparisons.count,
      images: sortedImages,
      comparisons: sortedComparisons
    )
    return try VisualRegressionAnalyzer.writeReport(report, to: directory)
  }
}

/// 严格可视化像素质量、双语差异、响应式断点与确定性指纹回归测试套件。
@MainActor
@Suite("Visual: Strict Pixel & Regression Verification", .serialized)
struct VisualRegressionTests {
  private static let expectedBackingScale: CGFloat = 2.0  // 离屏位图渲染采用的高分屏缩放倍率
  private static let standardWindowSize = CGSize(width: 1140, height: 720)  // 主工作区标准逻辑点窗口尺寸
  private static let settingsWindowSize = CGSize(width: 500, height: 640)  // 偏好设置页标准逻辑点窗口尺寸
  private static let minimumLuminanceStdDev = 0.03  // 防止空白或纯色崩溃画面的最小亮度标准差
  private static let minimumNonTransparentRatio = 0.99  // 离屏窗口渲染最小非透明像素覆盖率
  private static let minimumLightDarkLuminanceGap = 0.25  // 浅色与深色模式最小平均亮度差值
  private static let maxDeterministicPixelDiffRatio = 0.005  // 同界面连续渲染允许的最大像素差异率
  private static let responsiveBreakpoints: [ResponsiveBreakpoint] = [  // 响应式窗口断点配置
    ResponsiveBreakpoint(
      id: "bp_920x600_floating_min",
      size: CGSize(width: 920, height: 600),
      floating: true
    ),
    ResponsiveBreakpoint(
      id: "bp_1027x680_floating_edge",
      size: CGSize(width: 1027, height: 680),
      floating: true
    ),
    ResponsiveBreakpoint(
      id: "bp_1028x680_docked_edge",
      size: CGSize(width: 1028, height: 680),
      floating: false
    ),
    ResponsiveBreakpoint(
      id: "bp_1140x720_standard",
      size: CGSize(width: 1140, height: 720),
      floating: false
    ),
  ]

  /// 校验关键主界面在浅色与深色模式下的像素尺寸完整性、画质分布与显著亮度对比度。
  @Test("Render integrity, pixel dimensions, and light/dark contrast across core screens")
  func renderIntegrityAndThemeContrast() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated)

    try verifyLightDarkPair(
      pairID: "contrast_software",
      lightSpec: VisualCaptureSpec(
        id: "core_software_light",
        category: "integrity",
        filename: "reg_01_software_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_software_dark",
        category: "integrity",
        filename: "reg_02_software_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSoftwareRootView(engine: engine)
    }

    try verifyLightDarkPair(
      pairID: "contrast_deep_cleanup",
      lightSpec: VisualCaptureSpec(
        id: "core_deep_cleanup_light",
        category: "integrity",
        filename: "reg_03_deep_cleanup_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_deep_cleanup_dark",
        category: "integrity",
        filename: "reg_04_deep_cleanup_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeDeepCleanupRootView(engine: engine)
    }

    try verifyLightDarkPair(
      pairID: "contrast_diagnostics",
      lightSpec: VisualCaptureSpec(
        id: "core_diagnostics_light",
        category: "integrity",
        filename: "reg_05_diagnostics_light.png",
        size: Self.standardWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_diagnostics_dark",
        category: "integrity",
        filename: "reg_06_diagnostics_dark.png",
        size: Self.standardWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeDiagnosticsRootView(engine: engine)
    }

    try verifyLightDarkPair(
      pairID: "contrast_settings",
      lightSpec: VisualCaptureSpec(
        id: "core_settings_light",
        category: "integrity",
        filename: "reg_07_settings_light.png",
        size: Self.settingsWindowSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "core_settings_dark",
        category: "integrity",
        filename: "reg_08_settings_dark.png",
        size: Self.settingsWindowSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      makeSettingsView(engine: engine)
    }
  }

  /// 校验同一主界面在中英文语言环境下的离屏像素差异率大于零以证实本地化生效。
  @Test("Bilingual zh-Hans vs en rendering produces measurable pixel difference")
  func bilingualPixelDifference() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated)

    let zhSpec = VisualCaptureSpec(
      id: "l10n_software_zh_hans",
      category: "localization",
      filename: "reg_09_software_zh_hans_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .chineseSimplified
    )
    let enSpec = VisualCaptureSpec(
      id: "l10n_software_en",
      category: "localization",
      filename: "reg_10_software_en_light.png",
      size: Self.standardWindowSize,
      dark: false,
      language: .english
    )

    let zhResult = try captureAndVerify(
      makeSoftwareRootView(engine: engine),
      spec: zhSpec,
      in: outDir
    )
    let enResult = try captureAndVerify(
      makeSoftwareRootView(engine: engine),
      spec: enSpec,
      in: outDir
    )

    let diffRatio = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: zhResult.url,
      rhsURL: enResult.url
    )
    let distance = VisualRegressionAnalyzer.hammingDistance(
      zhResult.metrics.dHash,
      enResult.metrics.dHash
    )
    #expect(diffRatio > 0.0)

    let comparison = VisualRegressionComparisonRecord(
      id: "localization_software_zh_vs_en",
      kind: "localizationDiff",
      lhsFilename: zhSpec.filename,
      rhsFilename: enSpec.filename,
      hammingDistance: distance,
      pixelDiffRatio: diffRatio,
      luminanceDelta: abs(zhResult.metrics.meanLuminance - enResult.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: comparison, in: outDir)
  }

  /// 校验四个响应式窗口断点下的像素尺寸精确性、布局切换边界与非空有效渲染。
  @Test("Responsive breakpoints render exact dimensions and non-empty frames")
  func responsiveBreakpointsRendering() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated)

    for (index, breakpoint) in Self.responsiveBreakpoints.enumerated() {
      #expect(MacLayout(size: breakpoint.size).floatingInspector == breakpoint.floating)
      let spec = VisualCaptureSpec(
        id: breakpoint.id,
        category: "responsive",
        filename: String(format: "reg_%02d_%@.png", 11 + index, breakpoint.id),
        size: breakpoint.size,
        dark: true,
        language: .chineseSimplified
      )
      _ = try captureAndVerify(makeSoftwareRootView(engine: engine), spec: spec, in: outDir)
    }
  }

  /// 校验同一静态界面连续两次渲染的零抖动指纹一致性并验证结构化 JSON 报告输出。
  @Test("Deterministic consecutive rendering yields zero dHash drift and writes JSON report")
  func deterministicRepeatedRenderingAndReport() throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated)

    let pass1Spec = VisualCaptureSpec(
      id: "det_software_pass1",
      category: "determinism",
      filename: "reg_15_determinism_pass1_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_software_pass2",
      category: "determinism",
      filename: "reg_16_determinism_pass2_dark.png",
      size: Self.standardWindowSize,
      dark: true,
      language: .chineseSimplified
    )

    let pass1 = try captureAndVerify(
      makeSoftwareRootView(engine: engine),
      spec: pass1Spec,
      in: outDir
    )
    let pass2 = try captureAndVerify(
      makeSoftwareRootView(engine: engine),
      spec: pass2Spec,
      in: outDir
    )

    let distance = VisualRegressionAnalyzer.hammingDistance(
      pass1.metrics.dHash,
      pass2.metrics.dHash
    )
    let diffRatio = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: pass1.url,
      rhsURL: pass2.url
    )
    #expect(distance == 0)
    #expect(diffRatio < Self.maxDeterministicPixelDiffRatio)

    let comparison = VisualRegressionComparisonRecord(
      id: "determinism_software_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: distance,
      pixelDiffRatio: diffRatio,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    let reportURL = try VisualRegressionReportAccumulator.shared.record(
      comparison: comparison,
      in: outDir
    )

    #expect(reportURL.lastPathComponent == VisualRegressionAnalyzer.reportFilename)
    #expect(FileManager.default.fileExists(atPath: reportURL.path))
    let reportData = try Data(contentsOf: reportURL)
    let decoded = try JSONDecoder().decode(VisualRegressionReport.self, from: reportData)
    #expect(decoded.schemaVersion == VisualRegressionAnalyzer.reportSchemaVersion)
    #expect(decoded.totalImages == decoded.images.count)
    #expect(decoded.totalComparisons == decoded.comparisons.count)
    #expect(decoded.images.contains { $0.id == pass1Spec.id })
    #expect(decoded.images.contains { $0.id == pass2Spec.id })
    #expect(
      decoded.comparisons.contains {
        $0.id == comparison.id && $0.hammingDistance == 0
          && $0.pixelDiffRatio < Self.maxDeterministicPixelDiffRatio
      }
    )
  }

  /// 使用合成确定性位图验证视觉分析器的亮度、标准差、汉明距离与像素差异率数学精度。
  @Test("VisualRegressionAnalyzer computes exact metrics on synthetic bitmaps")
  func analyzerSyntheticBitmapAccuracy() throws {
    let blackImage = try makeSolidCGImage(width: 16, height: 16, gray: 0)
    let whiteImage = try makeSolidCGImage(width: 16, height: 16, gray: 255)
    let splitImage = try makeSplitCGImage(width: 16, height: 16)

    let blackMetrics = try VisualRegressionAnalyzer.analyze(image: blackImage)
    let whiteMetrics = try VisualRegressionAnalyzer.analyze(image: whiteImage)
    let splitMetrics = try VisualRegressionAnalyzer.analyze(image: splitImage)

    #expect(blackMetrics.width == 16)
    #expect(blackMetrics.height == 16)
    #expect(blackMetrics.meanLuminance == 0.0)
    #expect(blackMetrics.luminanceStdDev == 0.0)
    #expect(blackMetrics.nonTransparentPixelRatio == 1.0)

    #expect(abs(whiteMetrics.meanLuminance - 1.0) < 0.0001)
    #expect(whiteMetrics.luminanceStdDev < 0.0001)
    #expect(abs(splitMetrics.meanLuminance - 0.5) < 0.0001)
    #expect(abs(splitMetrics.luminanceStdDev - 0.5) < 0.0001)

    #expect(VisualRegressionAnalyzer.hammingDistance(0b1010, 0b1100) == 2)
    #expect(VisualRegressionAnalyzer.hammingDistance(splitMetrics.dHash, splitMetrics.dHash) == 0)
    let blackVsWhiteDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhs: blackImage,
      rhs: whiteImage
    )
    let blackVsSplitDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhs: blackImage,
      rhs: splitImage
    )
    #expect(abs(blackVsWhiteDiff - 1.0) < 0.0001)
    #expect(abs(blackVsSplitDiff - 0.5) < 0.0001)
  }

  /// 初始化 AppKit 运行环境并确保视觉回归输出目录存在。
  private func prepareOutputDirectory() throws -> URL {
    _ = NSApplication.shared
    let directory = OhMyMacVisualTests.outputDirectory
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    return directory
  }

  /// 渲染指定视图并严格断言尺寸、亮度标准差与非透明覆盖率，同时写入汇总器。
  private func captureAndVerify<V: View>(
    _ view: V,
    spec: VisualCaptureSpec,
    in directory: URL
  ) throws -> (url: URL, metrics: VisualImageMetrics) {
    let harness = OhMyMacVisualTests()
    try LocalizationStore.shared.withTemporaryLanguage(spec.language) {
      try harness.capture(
        view,
        filename: spec.filename,
        size: spec.size,
        dark: spec.dark,
        in: directory
      )
    }

    let pngURL = directory.appendingPathComponent(spec.filename)
    let metrics = try VisualRegressionAnalyzer.analyze(pngURL: pngURL)

    let expectedPixelWidth = Int(spec.size.width * Self.expectedBackingScale)
    let expectedPixelHeight = Int(spec.size.height * Self.expectedBackingScale)
    #expect(metrics.width == expectedPixelWidth)
    #expect(metrics.height == expectedPixelHeight)
    #expect(metrics.luminanceStdDev > Self.minimumLuminanceStdDev)
    #expect(metrics.nonTransparentPixelRatio >= Self.minimumNonTransparentRatio)

    let record = VisualRegressionImageRecord(
      id: spec.id,
      category: spec.category,
      filename: spec.filename,
      appearance: spec.dark ? "dark" : "light",
      language: spec.language.resolvedCode,
      pointWidth: Int(spec.size.width),
      pointHeight: Int(spec.size.height),
      backingScaleFactor: Double(Self.expectedBackingScale),
      metrics: metrics,
      dHashHex: metrics.dHashHex
    )
    _ = try VisualRegressionReportAccumulator.shared.record(image: record, in: directory)
    return (pngURL, metrics)
  }

  /// 对同一视图成对执行浅色与深色渲染并校验亮度差值与对比度记录。
  private func verifyLightDarkPair<V: View>(
    pairID: String,
    lightSpec: VisualCaptureSpec,
    darkSpec: VisualCaptureSpec,
    in directory: URL,
    makeView: () -> V
  ) throws {
    let lightResult = try captureAndVerify(makeView(), spec: lightSpec, in: directory)
    let darkResult = try captureAndVerify(makeView(), spec: darkSpec, in: directory)

    let luminanceDelta = lightResult.metrics.meanLuminance - darkResult.metrics.meanLuminance
    #expect(luminanceDelta > Self.minimumLightDarkLuminanceGap)

    let diffRatio = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: lightResult.url,
      rhsURL: darkResult.url
    )
    let distance = VisualRegressionAnalyzer.hammingDistance(
      lightResult.metrics.dHash,
      darkResult.metrics.dHash
    )
    let comparison = VisualRegressionComparisonRecord(
      id: pairID,
      kind: "themeContrast",
      lhsFilename: lightSpec.filename,
      rhsFilename: darkSpec.filename,
      hammingDistance: distance,
      pixelDiffRatio: diffRatio,
      luminanceDelta: luminanceDelta
    )
    _ = try VisualRegressionReportAccumulator.shared.record(
      comparison: comparison,
      in: directory
    )
  }

  /// 构建确定性应用管理主工作区视图。
  private func makeSoftwareRootView(engine: MockOhMyMacEngine) -> RootSplitView {
    RootSplitView(
      engine: engine,
      initialSection: .software,
      softwareStore: SoftwareStore(
        engine: engine,
        autoRefreshOnAppear: false,
        initialSelection: MockOhMyMacEngine.sampleItems.first?.id
      )
    )
  }

  /// 构建确定性深度清理主工作区视图。
  private func makeDeepCleanupRootView(engine: MockOhMyMacEngine) -> RootSplitView {
    RootSplitView(
      engine: engine,
      initialSection: .deepCleanup,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false),
      cleanupStore: CleanupStore(
        engine: engine,
        initialReport: MockOhMyMacEngine.sampleCleanupReport,
        initialSelection: MockOhMyMacEngine.sampleCleanupItems.first?.id
      )
    )
  }

  /// 构建确定性内核诊断主工作区视图。
  private func makeDiagnosticsRootView(engine: MockOhMyMacEngine) -> RootSplitView {
    RootSplitView(
      engine: engine,
      initialSection: .diagnostics,
      softwareStore: SoftwareStore(engine: engine, autoRefreshOnAppear: false)
    )
  }

  /// 构建确定性偏好设置窗口视图。
  private func makeSettingsView(engine: MockOhMyMacEngine) -> MacSettingsView {
    let fdaStatus = FullDiskAccessStatus(
      isGranted: true,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )
    return MacSettingsView(engine: engine, health: engine.health(), initialFDAStatus: fdaStatus)
  }

  /// 生成纯色不透明合成图像用于校验分析器基础统计精度。
  private func makeSolidCGImage(width: Int, height: Int, gray: UInt8) throws -> CGImage {
    let bytes = [UInt8](repeating: 0, count: width * height * 4)
    var filled = bytes
    for index in 0..<(width * height) {
      let offset = index * 4
      filled[offset] = gray
      filled[offset + 1] = gray
      filled[offset + 2] = gray
      filled[offset + 3] = 255
    }
    return try makeCGImage(from: filled, width: width, height: height)
  }

  /// 生成左右半黑半白合成图像用于校验标准差与像素差异率精度。
  private func makeSplitCGImage(width: Int, height: Int) throws -> CGImage {
    var bytes = [UInt8](repeating: 0, count: width * height * 4)
    let halfWidth = width / 2
    for row in 0..<height {
      for col in 0..<width {
        let offset = (row * width + col) * 4
        let value: UInt8 = col < halfWidth ? 0 : 255
        bytes[offset] = value
        bytes[offset + 1] = value
        bytes[offset + 2] = value
        bytes[offset + 3] = 255
      }
    }
    return try makeCGImage(from: bytes, width: width, height: height)
  }

  /// 从 RGBA8 原始字节数组构造 CoreGraphics 图像对象。
  private func makeCGImage(from rgbaBytes: [UInt8], width: Int, height: Int) throws -> CGImage {
    let bytesPerRow = width * 4
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo =
      CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
    var mutableBytes = rgbaBytes
    let created: CGImage? = mutableBytes.withUnsafeMutableBytes { rawBuffer in
      guard let baseAddress = rawBuffer.baseAddress else { return nil }
      guard
        let context = CGContext(
          data: baseAddress,
          width: width,
          height: height,
          bitsPerComponent: 8,
          bytesPerRow: bytesPerRow,
          space: colorSpace,
          bitmapInfo: bitmapInfo
        )
      else {
        return nil
      }
      return context.makeImage()
    }
    guard let image = created else {
      throw VisualRegressionAnalyzerError.bitmapContextCreationFailed(width: width, height: height)
    }
    return image
  }
}
