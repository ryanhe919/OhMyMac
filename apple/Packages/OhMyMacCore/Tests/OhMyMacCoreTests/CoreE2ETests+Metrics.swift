// 验证 Swift 经由 UniFFI 调用真实 Rust 硬件实时指标采集引擎的端到端数据链路与高频循环稳定性。

import Foundation
import Testing

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证真实 RustOhMyMacEngine 在 Background 与 ActivePopover 模式下返回有效的本机硬件指标快照。
  @Test("UniFFI System Metrics E2E returns real RAM, CPU cores, disk capacity, and uptime")
  func uniffiSystemMetricsActiveAndBackgroundRoundTrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)

    let bg = await engine.sampleSystemMetrics(mode: .background)
    #expect(bg.mode == .background)
    #expect(bg.memory.totalBytes > 0)
    #expect(bg.cpu.coreCount > 0)
    #expect(bg.cpu.perCoreUsagePercent.count == Int(bg.cpu.coreCount))
    #expect(bg.disk.totalBytes > 0)
    #expect(bg.cpu.uptimeSecs > 0)
    #expect(bg.cpu.topProcesses.isEmpty)
    #expect(bg.memory.topProcesses.isEmpty)

    let active = await engine.sampleSystemMetrics(mode: .activePopover)
    #expect(active.mode == .activePopover)
    #expect(active.memory.totalBytes == bg.memory.totalBytes)
    #expect(active.cpu.coreCount == bg.cpu.coreCount)
    #expect(active.disk.totalBytes > 0)
    #expect(active.cpu.totalUsagePercent >= 0.0 && active.cpu.totalUsagePercent <= 100.0)
    #expect(!active.cpu.topProcesses.isEmpty)
    #expect(active.cpu.topProcesses.count <= 5)
    #expect(!active.memory.topProcesses.isEmpty)
    #expect(active.memory.topProcesses.count <= 5)
  }

  /// 验证连续 100 次 UniFFI 跨语言指标采样与原生 CoreWLAN/IOKit 覆盖采集稳定运行且无异常。
  @Test("UniFFI System Metrics 100-sample loop and native macOS overlay remain stable")
  func uniffiSystemMetrics100SampleLoopStability() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let collector = MacOSHardwareMetricsCollector()

    for _ in 0..<100 {
      let snap = await engine.sampleSystemMetrics(mode: .background)
      #expect(snap.memory.totalBytes > 0)
      #expect(snap.cpu.coreCount > 0)
      #expect(snap.disk.totalBytes > 0)
      #expect(snap.cpu.totalUsagePercent >= 0.0 && snap.cpu.totalUsagePercent <= 100.0)
      if let charge = snap.battery.chargePercent {
        #expect(charge <= 100)
      }
    }

    let overlay = collector.collect(mode: .activePopover)
    let activeSnap = await engine.sampleSystemMetrics(mode: .activePopover)
    let merged = MacOSHardwareMetricsCollector.merge(snapshot: activeSnap, overlay: overlay)
    #expect(merged.memory.totalBytes > 0)
    #expect(merged.disk.totalBytes > 0)
    #expect(merged.cpu.coreCount > 0)
  }
}
