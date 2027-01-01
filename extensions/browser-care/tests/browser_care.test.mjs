import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MIN_IDLE_MINUTES,
  MAX_IDLE_MINUTES_BOUND,
  MIN_IDLE_MINUTES_BOUND,
  analyzeTabs,
  normalizeIdleMinutes,
  normalizeSafeDomain,
  sanitizeTabUrl,
  selectTabsForAction,
} from "../src/tab_analyzer.js";
import {
  MAX_NATIVE_PAYLOAD_BYTES,
  MAX_TELEMETRY_DOMAINS,
  MAX_TELEMETRY_TABS,
  NATIVE_HOST_NAME,
  buildActionResultMessage,
  buildTelemetryMessage,
  createNativeReconnectState,
  detectChromiumBrowser,
  utf8ByteLength,
  validateIncomingAction,
  validateSafeDomain,
} from "../src/protocol.js";
import { INITIAL_HANDSHAKE_TIMEOUT_MS, setupBackgroundWorker } from "../src/background.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_ROOT = path.resolve(__dirname, "..");

test("manifest.json enforces MV3 least-privilege permissions and forbids privacy-invasive scopes", () => {
  const manifestPath = path.join(EXTENSION_ROOT, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.name, "OhMyMac Browser Care");
  assert.deepEqual(
    [...manifest.permissions].sort(),
    ["alarms", "nativeMessaging", "storage", "tabs"]
  );

  const forbiddenPermissions = [
    "cookies",
    "scripting",
    "webRequest",
    "webRequestBlocking",
    "history",
    "bookmarks",
    "<all_urls>",
    "debugger",
    "downloads",
  ];
  for (const perm of forbiddenPermissions) {
    assert.ok(
      !manifest.permissions.includes(perm),
      `Manifest must strictly forbid permission: ${perm}`
    );
  }
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.optional_host_permissions, undefined);
});

test("sanitizeTabUrl strictly strips credentials, query strings, and fragments", () => {
  const scrubbed = sanitizeTabUrl(
    "https://alice:super-secret@GitHub.COM:8443/org/repo/pulls/?token=ghp_secret123&code=abc#private-anchor"
  );
  assert.equal(scrubbed.isWebUrl, true);
  assert.equal(scrubbed.isProtectedScheme, false);
  assert.equal(scrubbed.domain, "github.com");
  assert.equal(scrubbed.canonicalKey, "https://github.com:8443/org/repo/pulls");
  assert.equal(scrubbed.displayPath, "/org/repo/pulls");
  assert.ok(!scrubbed.canonicalKey.includes("alice"));
  assert.ok(!scrubbed.canonicalKey.includes("super-secret"));
  assert.ok(!scrubbed.canonicalKey.includes("token="));
  assert.ok(!scrubbed.canonicalKey.includes("private-anchor"));
});

test("sanitizeTabUrl marks internal browser schemes as protected non-web URLs", () => {
  const internalUrls = [
    "chrome://extensions/",
    "arc://settings/general",
    "edge://flags",
    "brave://rewards",
    "about:blank",
    "file:///Users/demo/secret.pdf",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
    "devtools://devtools/bundled/inspector.html",
    "",
    "not-a-valid-url",
  ];
  for (const raw of internalUrls) {
    const res = sanitizeTabUrl(raw);
    assert.equal(res.isWebUrl, false, `Expected non-web for: ${raw}`);
    assert.equal(res.isProtectedScheme, true, `Expected protected scheme for: ${raw}`);
    assert.equal(res.domain, "");
    assert.equal(res.canonicalKey, "");
  }
});

test("analyzeTabs preserves canonical duplicate copy by priority (active > pinned > audible > most recent)", () => {
  const now = 1_766_550_000_000;
  const tabs = [
    // Group 1: active vs older normal copy (tracking param differs only) -> keep active (id 10), close 11
    {
      id: 10,
      url: "https://github.com/ryanhe919/OhMyMac?tab=readme",
      active: true,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: now - 10_000,
    },
    {
      id: 11,
      url: "https://github.com/ryanhe919/OhMyMac/?tab=readme&utm_source=digest",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: now - 5_000,
    },
    // Group 2: pinned vs normal -> keep pinned (id 20), close 21
    {
      id: 20,
      url: "https://linear.app/ohmymac/inbox",
      active: false,
      pinned: true,
      audible: false,
      discarded: false,
      lastAccessed: now - 90 * 60_000,
    },
    {
      id: 21,
      url: "https://linear.app/ohmymac/inbox/",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: now - 2 * 60_000,
    },
    // Group 3: audible vs normal -> keep audible (id 30), close 31
    {
      id: 30,
      url: "https://music.example.com/live",
      active: false,
      pinned: false,
      audible: true,
      discarded: false,
      lastAccessed: now - 50 * 60_000,
    },
    {
      id: 31,
      url: "https://music.example.com/live?utm_source=x",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: now - 1 * 60_000,
    },
    // Group 4: two normal tabs (same query with different order/tracking) -> keep most recently accessed (id 41), close 40
    {
      id: 40,
      url: "https://docs.rs/tokio/latest?search=unix&fbclid=abc123",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: now - 80 * 60_000,
    },
    {
      id: 41,
      url: "https://docs.rs/tokio/latest?search=unix",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: now - 5 * 60_000,
    },
  ];

  const analysis = analyzeTabs(tabs, { nowMs: now, minIdleMinutes: 30 });
  assert.deepEqual([...analysis.duplicateTabIds].sort((a, b) => a - b), [11, 21, 31, 40]);
  assert.equal(analysis.summary.duplicateTabCount, 4);
  assert.equal(analysis.summary.totalTabs, 8);
  assert.equal(analysis.summary.activeTabs, 1);
  assert.equal(analysis.summary.pinnedTabs, 1);
  assert.equal(analysis.summary.audibleTabs, 1);
});

test("analyzeTabs preserves distinct query params and SPA hash routes without false-positive duplicate closure", () => {
  const now = 1_766_550_000_000;
  const tabs = [
    { id: 101, url: "https://www.youtube.com/watch?v=videoA", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 1_000 },
    { id: 102, url: "https://www.youtube.com/watch?v=videoB", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 2_000 },
    { id: 103, url: "https://www.google.com/search?q=rust", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 3_000 },
    { id: 104, url: "https://www.google.com/search?q=swift", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 4_000 },
    { id: 105, url: "https://mail.google.com/mail/u/0/#inbox", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 5_000 },
    { id: 106, url: "https://mail.google.com/mail/u/0/#sent/msg123", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 6_000 },
    { id: 107, url: "https://www.youtube.com/watch?v=videoA&utm_medium=share&si=xyz", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 7_000 },
  ];

  const analysis = analyzeTabs(tabs, { nowMs: now, minIdleMinutes: 30 });
  assert.deepEqual(analysis.duplicateTabIds, [107]);
  assert.equal(analysis.summary.duplicateTabCount, 1);

  const telemetry = buildTelemetryMessage("chrome", analysis, Math.floor(now / 1000));
  const serialized = JSON.stringify(telemetry);
  assert.ok(!serialized.includes("videoA"));
  assert.ok(!serialized.includes("msg123"));
  assert.ok(!serialized.includes("?v="));
});

test("analyzeTabs never marks active, pinned, audible, discarded, or internal tabs as inactive discard candidates", () => {
  const now = 1_766_550_000_000;
  const twoHoursAgo = now - 120 * 60_000;
  const fiveMinsAgo = now - 5 * 60_000;

  const tabs = [
    { id: 1, url: "https://a.example.com/1", active: true, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 2, url: "https://a.example.com/2", active: false, pinned: true, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 3, url: "https://a.example.com/3", active: false, pinned: false, audible: true, discarded: false, lastAccessed: twoHoursAgo },
    { id: 4, url: "https://a.example.com/4", active: false, pinned: false, audible: false, discarded: true, lastAccessed: twoHoursAgo },
    { id: 5, url: "chrome://settings", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 6, url: "arc://extensions", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 7, url: "https://fresh.example.com/", active: false, pinned: false, audible: false, discarded: false, lastAccessed: fiveMinsAgo },
    { id: 8, url: "https://stale.example.com/report", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
  ];

  const analysis = analyzeTabs(tabs, { nowMs: now, minIdleMinutes: 30 });
  assert.deepEqual(analysis.inactiveTabIds, [8]);
  assert.equal(analysis.summary.inactiveTabCount, 1);
  assert.equal(analysis.summary.discardedTabs, 1);
  assert.equal(analysis.skippedProtectedInactiveCount, 5);

  const discardSelection = selectTabsForAction(
    tabs,
    { action: "discard_inactive", minIdleMinutes: 30 },
    { nowMs: now }
  );
  assert.deepEqual(discardSelection.targetTabIds, [8]);
  assert.equal(discardSelection.skippedProtectedCount, 5);
});

test("analyzeTabs aggregates domains sorted by tab count desc then domain asc and protects special tabs on close_domain_tabs", () => {
  const now = 1_766_550_000_000;
  const tabs = [
    { id: 1, url: "https://figma.com/file/a", active: false, pinned: true, audible: false, discarded: false, lastAccessed: now },
    { id: 2, url: "https://figma.com/file/b", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now },
    { id: 3, url: "https://github.com/a", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now },
    { id: 4, url: "https://github.com/b", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now },
    { id: 5, url: "https://github.com/c", active: true, pinned: false, audible: false, discarded: false, lastAccessed: now },
    { id: 6, url: "https://alpha.dev/1", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now },
    { id: 7, url: "https://alpha.dev/2", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now },
  ];

  const analysis = analyzeTabs(tabs, { nowMs: now });
  assert.deepEqual(
    analysis.domains.map((d) => d.domain),
    ["github.com", "alpha.dev", "figma.com"]
  );
  assert.equal(analysis.domains[0].tabCount, 3);
  assert.equal(analysis.domains[0].closableCount, 2);

  const closeFigma = selectTabsForAction(
    tabs,
    { action: "close_domain_tabs", domain: "figma.com" },
    { nowMs: now }
  );
  assert.deepEqual(closeFigma.targetTabIds, [2]);
  assert.equal(closeFigma.skippedProtectedCount, 1);
});

test("protocol builder strips all URL/query/credential leaks and enforces 256 KiB payload ceiling", () => {
  assert.equal(NATIVE_HOST_NAME, "com.ohmymac.browser_care");
  assert.equal(MAX_NATIVE_PAYLOAD_BYTES, 262144);

  const now = 1_766_550_000_000;
  const analysis = analyzeTabs(
    [
      {
        id: 1,
        url: "https://user:pass@secret.example.com/auth?session_cookie=xyz#frag",
        active: false,
        pinned: false,
        audible: false,
        discarded: false,
        lastAccessed: now - 45 * 60_000,
      },
    ],
    { nowMs: now, minIdleMinutes: 30 }
  );

  const telemetry = buildTelemetryMessage("chrome", analysis, 1_766_550_000);
  const serialized = JSON.stringify(telemetry);
  assert.equal(telemetry.type, "telemetry_snapshot");
  assert.equal(telemetry.browser, "chrome");
  assert.equal(telemetry.domains.length, 1);
  assert.equal(telemetry.domains[0].domain, "secret.example.com");
  assert.ok(!serialized.includes("session_cookie"));
  assert.ok(!serialized.includes("user:pass"));
  assert.ok(!serialized.includes("#frag"));
  assert.ok(utf8ByteLength(serialized) <= MAX_NATIVE_PAYLOAD_BYTES);

  // Oversized domain list must truncate cleanly within 256 KiB and <= 500 domains.
  const hugeDomains = Array.from({ length: 1200 }, (_, i) => ({
    domain: `sub-${i}-${"a".repeat(200)}.example.com`,
    tabCount: 2,
    duplicateCount: 1,
    inactiveCount: 0,
    closableCount: 1,
  }));
  const bounded = buildTelemetryMessage("arc", { summary: analysis.summary, domains: hugeDomains }, 1_766_550_000);
  assert.ok(bounded.domains.length <= 500);
  assert.ok(utf8ByteLength(JSON.stringify(bounded)) <= MAX_NATIVE_PAYLOAD_BYTES);
});

test("validateIncomingAction rejects oversized payloads, unknown opcodes, and malicious domains", () => {
  const validDup = validateIncomingAction({
    type: "execute_action",
    request_id: "req-100",
    action: "close_duplicates",
  });
  assert.equal(validDup.valid, true);
  assert.equal(validDup.command.action, "close_duplicates");

  const validDomain = validateIncomingAction({
    type: "execute_action",
    request_id: "req-101",
    action: "close_domain_tabs",
    domain: "GitHub.COM",
  });
  assert.equal(validDomain.valid, true);
  assert.equal(validDomain.command.domain, "github.com");

  const badOpcode = validateIncomingAction({
    type: "execute_action",
    request_id: "req-102",
    action: "steal_cookies",
  });
  assert.equal(badOpcode.valid, false);

  const badType = validateIncomingAction({
    type: "eval_script",
    request_id: "req-103",
    action: "close_duplicates",
  });
  assert.equal(badType.valid, false);

  const badDomain = validateIncomingAction({
    type: "execute_action",
    request_id: "req-104",
    action: "close_domain_tabs",
    domain: "https://evil.com/path?x=1",
  });
  assert.equal(badDomain.valid, false);

  const oversized = validateIncomingAction({
    type: "execute_action",
    request_id: "req-105",
    action: "close_duplicates",
    padding: "x".repeat(MAX_NATIVE_PAYLOAD_BYTES + 100),
  });
  assert.equal(oversized.valid, false);

  assert.equal(validateSafeDomain("evil..com"), null);
  assert.equal(validateSafeDomain("ok.example.org"), "ok.example.org");
  assert.equal(normalizeIdleMinutes(-5), 1);
  assert.equal(normalizeIdleMinutes(999_999), 10080);
  assert.equal(detectChromiumBrowser("Mozilla/5.0 Edg/130.0"), "edge");
  assert.equal(detectChromiumBrowser("Mozilla/5.0", true), "brave");
  assert.equal(detectChromiumBrowser("Mozilla/5.0 Arc/1.70"), "arc");
  assert.equal(detectChromiumBrowser("Mozilla/5.0 Chrome/131.0"), "chrome");

  const actionRes = buildActionResultMessage({
    requestId: "req-200",
    browser: "chrome",
    action: "close_duplicates",
    succeeded: true,
    affectedTabs: 3,
    skippedProtectedTabs: 1,
    summary: "Closed 3 duplicate tabs",
  });
  assert.equal(actionRes.type, "action_result");
  assert.equal(actionRes.affected_tabs, 3);
  assert.equal(actionRes.skipped_protected_tabs, 1);
});

test("native reconnect state machine strictly escalates backoff on immediate disconnects and resets only after pong", async () => {
  const { createNativeReconnectState } = await import("../src/protocol.js");
  const state = createNativeReconnectState({ initialDelayMs: 1_000, maxDelayMs: 8_000 });

  state.beginConnect("hs-1");
  assert.equal(state.snapshot().connected, false);
  assert.equal(state.recordDisconnect("Specified native messaging host not found"), 1_000);
  assert.equal(state.snapshot().connected, false);

  state.beginConnect("hs-2");
  assert.equal(state.recordDisconnect("Host exited immediately"), 2_000);

  state.beginConnect("hs-3");
  assert.equal(state.recordDisconnect("Host exited immediately"), 4_000);

  state.beginConnect("hs-4");
  assert.equal(state.recordDisconnect("Host exited immediately"), 8_000);

  state.beginConnect("hs-5");
  assert.equal(state.recordDisconnect("Host exited immediately"), 8_000);

  state.beginConnect("hs-6");
  assert.equal(state.confirmPong("wrong-id"), false);
  assert.equal(state.snapshot().connected, false);
  assert.equal(state.confirmPong("hs-6"), true);
  assert.equal(state.snapshot().connected, true);
  assert.equal(state.snapshot().nextDelayMs, 1_000);
  assert.equal(state.snapshot().lastError, null);
});

test("analyzeTabs skips negative/non-integer tab IDs, respects autoDiscardable=false, and aligns IPv6 hosts safely", () => {
  const now = 1_766_550_000_000;
  const twoHoursAgo = now - 120 * 60_000;
  const tabs = [
    { id: -1, url: "https://invalid.example.com", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 1.5, url: "https://float.example.com", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 10, url: "https://keep-awake.example.com/editor", active: false, pinned: false, audible: false, discarded: false, autoDiscardable: false, lastAccessed: twoHoursAgo },
    { id: 11, url: "http://[::1]:8080/dashboard", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    { id: 12, url: "https://ok.example.com/page", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
  ];

  const analysis = analyzeTabs(tabs, { nowMs: now, minIdleMinutes: 30 });
  assert.equal(analysis.summary.totalTabs, 3);
  assert.deepEqual([...analysis.inactiveTabIds].sort((a, b) => a - b), [11, 12]);
  assert.equal(analysis.skippedProtectedInactiveCount, 1);
  assert.deepEqual(
    analysis.domains.map((d) => d.domain),
    ["keep-awake.example.com", "ok.example.com"]
  );
});

test("buildTelemetryMessage clamps 2500-tab browser snapshots to MAX_TELEMETRY_TABS (2000) while preserving Rust invariants", () => {
  assert.equal(MAX_TELEMETRY_TABS, 2000);
  const now = 1_766_550_000_000;
  const twoHoursAgo = now - 120 * 60_000;

  const tabs = [];
  for (let i = 1; i <= 2500; i += 1) {
    const isHeavy = i <= 2100;
    tabs.push({
      id: i,
      url: isHeavy
        ? "https://heavy.example.com/shared-page?utm_source=" + i
        : `https://site-${i % 20}.example.org/doc/${i % 5}`,
      active: i === 1,
      pinned: i <= 5,
      audible: i === 2,
      discarded: i > 2200,
      lastAccessed: twoHoursAgo,
    });
  }

  const analysis = analyzeTabs(tabs, { nowMs: now, minIdleMinutes: 30 });
  assert.equal(analysis.summary.totalTabs, 2500);
  assert.ok(analysis.duplicateTabIds.length > 2000);

  const telemetry = buildTelemetryMessage("chrome", analysis, 1_766_550_000);
  assert.equal(telemetry.total_tabs, MAX_TELEMETRY_TABS);
  for (const counter of [
    telemetry.active_tabs,
    telemetry.pinned_tabs,
    telemetry.audible_tabs,
    telemetry.discarded_tabs,
    telemetry.duplicate_tabs,
    telemetry.inactive_tabs,
  ]) {
    assert.ok(counter >= 0 && counter <= telemetry.total_tabs, `counter ${counter} out of bounds`);
    assert.ok(counter <= MAX_TELEMETRY_TABS);
  }

  assert.ok(telemetry.domains.length > 0 && telemetry.domains.length <= MAX_TELEMETRY_DOMAINS);
  for (const domain of telemetry.domains) {
    assert.ok(domain.tab_count >= 0 && domain.tab_count <= telemetry.total_tabs);
    assert.ok(domain.duplicate_count >= 0 && domain.duplicate_count <= domain.tab_count);
    assert.ok(domain.inactive_count >= 0 && domain.inactive_count <= domain.tab_count);
    assert.ok(domain.closable_count >= 0 && domain.closable_count <= domain.tab_count);
  }
  assert.equal(telemetry.domains[0].domain, "heavy.example.com");
  assert.equal(telemetry.domains[0].tab_count, MAX_TELEMETRY_TABS);
  assert.ok(utf8ByteLength(JSON.stringify(telemetry)) <= MAX_NATIVE_PAYLOAD_BYTES);
});

/**
 * Create a lightweight mock `chrome` runtime/storage/tabs/alarms environment for background worker tests.
 */
function createMockChromeEnv({
  initDelayMs = 10,
  pongDelayMs = 25,
  disconnectDelayMs = null,
  disconnectError = "Specified native messaging host not found.",
} = {}) {
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onMessage: [],
    onAlarm: [],
    onActivated: [],
    onCreated: [],
    onUpdated: [],
    onRemoved: [],
  };
  const broadcastMessages = [];
  let activePort = null;

  const chromeApi = {
    runtime: {
      lastError: null,
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
      sendMessage: (msg) => {
        broadcastMessages.push(msg);
        return Promise.reject(new Error("Receiving end does not exist"));
      },
      connectNative: () => {
        const msgListeners = [];
        const disconnectListeners = [];
        const port = {
          onMessage: { addListener: (fn) => msgListeners.push(fn) },
          onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
          postMessage: (msg) => {
            if (msg?.type === "ping") {
              if (disconnectDelayMs !== null) {
                setTimeout(() => {
                  chromeApi.runtime.lastError = { message: disconnectError };
                  for (const fn of disconnectListeners) fn();
                  chromeApi.runtime.lastError = null;
                }, disconnectDelayMs);
              } else if (pongDelayMs !== null) {
                setTimeout(() => {
                  for (const fn of msgListeners) {
                    fn({ type: "pong", request_id: msg.request_id, host_version: "0.1.0" });
                  }
                }, pongDelayMs);
              }
            }
          },
          disconnect: () => {
            for (const fn of disconnectListeners) fn();
          },
          emitDisconnect: (errorText) => {
            chromeApi.runtime.lastError = { message: errorText };
            for (const fn of disconnectListeners) fn();
            chromeApi.runtime.lastError = null;
          },
        };
        activePort = port;
        return port;
      },
    },
    storage: {
      session: {
        get: () => new Promise((resolve) => setTimeout(() => resolve({}), initDelayMs)),
        set: () => Promise.resolve(),
      },
      local: {
        get: () => Promise.resolve({}),
        set: () => Promise.resolve(),
      },
    },
    alarms: {
      create: () => Promise.resolve(),
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) },
    },
    tabs: {
      query: () => Promise.resolve([]),
      remove: () => Promise.resolve(),
      discard: () => Promise.resolve(null),
      onActivated: { addListener: (fn) => listeners.onActivated.push(fn) },
      onCreated: { addListener: (fn) => listeners.onCreated.push(fn) },
      onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) },
      onRemoved: { addListener: (fn) => listeners.onRemoved.push(fn) },
    },
  };

  function sendRuntimeMessage(message) {
    return new Promise((resolve, reject) => {
      for (const fn of listeners.onMessage) {
        const keepOpen = fn(message, {}, resolve);
        if (keepOpen) return;
      }
      reject(new Error("No listener handled message"));
    });
  }

  return {
    chromeApi,
    broadcastMessages,
    sendRuntimeMessage,
    getActivePort: () => activePort,
  };
}

test("MV3 cold-start get_state awaits initial handshake pong before responding", async () => {
  assert.ok(INITIAL_HANDSHAKE_TIMEOUT_MS >= 600 && INITIAL_HANDSHAKE_TIMEOUT_MS <= 800);
  const env = createMockChromeEnv({ initDelayMs: 15, pongDelayMs: 25 });
  const worker = setupBackgroundWorker(env.chromeApi, {
    handshakeTimeoutMs: 700,
    navigator: { userAgent: "Mozilla/5.0 Chrome/131.0" },
  });
  try {
    const response = await env.sendRuntimeMessage({ type: "get_state" });
    assert.equal(response.nativeConnected, true);
    assert.equal(response.nativeLastError, null);
    assert.equal(response.browser, "chrome");
  } finally {
    worker.destroy();
  }
});

test("MV3 cold-start get_state bounds wait on slow pong and broadcasts native_status_changed when pong completes", async () => {
  const env = createMockChromeEnv({ initDelayMs: 5, pongDelayMs: 120 });
  const worker = setupBackgroundWorker(env.chromeApi, {
    handshakeTimeoutMs: 45,
    navigator: { userAgent: "Mozilla/5.0 Chrome/131.0" },
  });
  try {
    const start = Date.now();
    const initial = await env.sendRuntimeMessage({ type: "get_state" });
    const elapsed = Date.now() - start;
    assert.equal(initial.nativeConnected, false);
    assert.ok(elapsed < 110, `expected bounded handshake wait, took ${elapsed}ms`);

    await new Promise((resolve) => setTimeout(resolve, 140));
    assert.equal(worker.getReconnectSnapshot().connected, true);
    assert.ok(
      env.broadcastMessages.some(
        (msg) => msg.type === "native_status_changed" && msg.nativeConnected === true
      ),
      "expected native_status_changed push when pong completed"
    );

    env.getActivePort().emitDisconnect("Host exited");
    assert.ok(
      env.broadcastMessages.some(
        (msg) => msg.type === "native_status_changed" && msg.nativeConnected === false
      ),
      "expected native_status_changed push on disconnect"
    );
  } finally {
    worker.destroy();
  }
});

test("MV3 cold-start get_state settles immediately on host disconnect without stalling full timeout", async () => {
  const env = createMockChromeEnv({
    initDelayMs: 5,
    pongDelayMs: null,
    disconnectDelayMs: 10,
    disconnectError: "Specified native messaging host not found.",
  });
  const worker = setupBackgroundWorker(env.chromeApi, {
    handshakeTimeoutMs: 700,
    initialReconnectDelayMs: 60_000,
    navigator: { userAgent: "Mozilla/5.0 Chrome/131.0" },
  });
  try {
    const start = Date.now();
    const response = await env.sendRuntimeMessage({ type: "get_state" });
    const elapsed = Date.now() - start;
    assert.equal(response.nativeConnected, false);
    assert.equal(response.nativeLastError, "Specified native messaging host not found.");
    assert.ok(elapsed < 300, `expected early settle on disconnect, took ${elapsed}ms`);
  } finally {
    worker.destroy();
  }
});

test("popup.js subscribes to native_status_changed pushes from background worker", () => {
  const popupSource = fs.readFileSync(path.join(EXTENSION_ROOT, "popup/popup.js"), "utf8");
  assert.ok(popupSource.includes("chrome.runtime.onMessage.addListener"));
  assert.ok(popupSource.includes("native_status_changed"));
});

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createRichChromeEnv(overrides = {}) {
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onMessage: [],
    onAlarm: [],
    onActivated: [],
    onCreated: [],
    onUpdated: [],
    onRemoved: [],
  };
  let tabs = [...(overrides.tabs ?? [])];
  const sessionStore = { ...(overrides.sessionStore ?? {}) };
  const localStore = { ...(overrides.localStore ?? {}) };
  const broadcastMessages = [];
  const createdAlarms = [];
  const removedTabIds = [];
  const discardedTabIds = [];
  const ports = [];
  let activePort = null;

  const hooks = {
    connectNativeError: overrides.connectNativeError ?? null,
    postMessageError: overrides.postMessageError ?? null,
    disconnectThrows: overrides.disconnectThrows ?? false,
    sendMessageThrowsSync: overrides.sendMessageThrowsSync ?? false,
    sessionGetRejects: overrides.sessionGetRejects ?? false,
    sessionSetRejects: overrides.sessionSetRejects ?? false,
    localGetRejects: overrides.localGetRejects ?? false,
    localSetRejects: overrides.localSetRejects ?? false,
    alarmsCreateRejects: overrides.alarmsCreateRejects ?? false,
    tabsQueryError: overrides.tabsQueryError ?? null,
    removeFailIds: new Set(overrides.removeFailIds ?? []),
    discardNullIds: new Set(overrides.discardNullIds ?? []),
    discardFailIds: new Set(overrides.discardFailIds ?? []),
    autoPongDelayMs: overrides.autoPongDelayMs !== undefined ? overrides.autoPongDelayMs : 5,
  };

  const chromeApi = {
    runtime: {
      lastError: null,
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
      sendMessage: (msg) => {
        if (hooks.sendMessageThrowsSync) {
          throw new Error("sync sendMessage failure");
        }
        broadcastMessages.push(msg);
        return Promise.resolve();
      },
      connectNative: () => {
        if (hooks.connectNativeError) {
          const err = hooks.connectNativeError;
          throw err instanceof Error ? err : new Error(String(err));
        }
        const msgListeners = [];
        const disconnectListeners = [];
        const posted = [];
        const port = {
          posted,
          disconnected: false,
          onMessage: { addListener: (fn) => msgListeners.push(fn) },
          onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
          postMessage: (msg) => {
            if (typeof hooks.postMessageError === "function") {
              hooks.postMessageError(msg, port);
            } else if (hooks.postMessageError) {
              throw new Error(String(hooks.postMessageError));
            }
            posted.push(msg);
            if (msg?.type === "ping" && hooks.autoPongDelayMs !== null) {
              setTimeout(() => {
                for (const fn of msgListeners) {
                  fn({ type: "pong", request_id: msg.request_id });
                }
              }, hooks.autoPongDelayMs);
            }
          },
          disconnect: () => {
            port.disconnected = true;
            if (hooks.disconnectThrows) {
              throw new Error("port disconnect error");
            }
            for (const fn of disconnectListeners) fn();
          },
          emitMessage: (raw) => {
            for (const fn of msgListeners) fn(raw);
          },
          emitDisconnect: (errorText) => {
            chromeApi.runtime.lastError = errorText ? { message: errorText } : null;
            for (const fn of disconnectListeners) fn();
            chromeApi.runtime.lastError = null;
          },
        };
        activePort = port;
        ports.push(port);
        return port;
      },
    },
    storage: {
      session: {
        get: (key) =>
          hooks.sessionGetRejects
            ? Promise.reject(new Error("session get failed"))
            : Promise.resolve({ [key]: sessionStore[key] }),
        set: (obj) => {
          if (hooks.sessionSetRejects) {
            return Promise.reject(new Error("session set failed"));
          }
          Object.assign(sessionStore, obj);
          return Promise.resolve();
        },
      },
      local: {
        get: (key) =>
          hooks.localGetRejects
            ? Promise.reject(new Error("local get failed"))
            : Promise.resolve({ [key]: localStore[key] }),
        set: (obj) => {
          if (hooks.localSetRejects) {
            return Promise.reject(new Error("local set failed"));
          }
          Object.assign(localStore, obj);
          return Promise.resolve();
        },
      },
    },
    alarms: {
      create: (name, info) => {
        if (hooks.alarmsCreateRejects) {
          return Promise.reject(new Error("alarms create failed"));
        }
        createdAlarms.push({ name, info });
        return Promise.resolve();
      },
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) },
    },
    tabs: {
      query: () => {
        if (hooks.tabsQueryError) {
          return Promise.reject(new Error(hooks.tabsQueryError));
        }
        return Promise.resolve(tabs.map((t) => ({ ...t })));
      },
      remove: (tabId) => {
        if (hooks.removeFailIds.has(tabId)) {
          return Promise.reject(new Error(`cannot remove tab ${tabId}`));
        }
        removedTabIds.push(tabId);
        tabs = tabs.filter((t) => t.id !== tabId);
        return Promise.resolve();
      },
      discard: (tabId) => {
        if (hooks.discardFailIds.has(tabId)) {
          return Promise.reject(new Error(`cannot discard tab ${tabId}`));
        }
        discardedTabIds.push(tabId);
        if (hooks.discardNullIds.has(tabId)) {
          return Promise.resolve(null);
        }
        const found = tabs.find((t) => t.id === tabId);
        if (found) found.discarded = true;
        return Promise.resolve(found ?? { id: tabId, discarded: true });
      },
      onActivated: { addListener: (fn) => listeners.onActivated.push(fn) },
      onCreated: { addListener: (fn) => listeners.onCreated.push(fn) },
      onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) },
      onRemoved: { addListener: (fn) => listeners.onRemoved.push(fn) },
    },
  };

  function sendPopupMessage(message) {
    return new Promise((resolve) => {
      for (const fn of listeners.onMessage) {
        const keepOpen = fn(message, {}, resolve);
        if (keepOpen) return;
      }
      resolve(undefined);
    });
  }

  return {
    chromeApi,
    listeners,
    hooks,
    sessionStore,
    localStore,
    broadcastMessages,
    createdAlarms,
    removedTabIds,
    discardedTabIds,
    ports,
    getActivePort: () => activePort,
    sendPopupMessage,
  };
}

test("sanitizeTabUrl and normalizeSafeDomain handle non-strings, schemes, ports, and boundary lengths", () => {
  for (const invalid of [null, undefined, 42, {}, [], "   ", "http://", "ftp://example.com/file"]) {
    const result = sanitizeTabUrl(invalid);
    assert.equal(result.isWebUrl, false);
    assert.equal(result.isProtectedScheme, true);
    assert.equal(result.domain, "");
    assert.equal(result.canonicalKey, "");
    assert.equal(result.displayPath, "");
  }

  for (const blocked of [
    "javascript:alert(1)",
    "data:text/html,<h1>x</h1>",
    "blob:https://example.com/uuid",
    "view-source:https://example.com/",
  ]) {
    const result = sanitizeTabUrl(blocked);
    assert.equal(result.isWebUrl, false);
    assert.equal(result.isProtectedScheme, true);
  }

  const rootHttp = sanitizeTabUrl("  HTTP://Example.ORG/ ");
  assert.equal(rootHttp.isWebUrl, true);
  assert.equal(rootHttp.isProtectedScheme, false);
  assert.equal(rootHttp.domain, "example.org");
  assert.equal(rootHttp.canonicalKey, "http://example.org/");
  assert.equal(rootHttp.displayPath, "/");

  assert.equal(normalizeSafeDomain(null), null);
  assert.equal(normalizeSafeDomain(123), null);
  assert.equal(normalizeSafeDomain(""), null);
  assert.equal(normalizeSafeDomain("   "), null);
  assert.equal(normalizeSafeDomain("-leading.com"), null);
  assert.equal(normalizeSafeDomain("trailing-"), null);
  assert.equal(normalizeSafeDomain("trailing.dot."), null);
  assert.equal(normalizeSafeDomain("a..b.com"), null);
  assert.equal(normalizeSafeDomain("a".repeat(254)), null);
  assert.equal(normalizeSafeDomain("  Sub-1.Example.COM  "), "sub-1.example.com");
  assert.equal(validateSafeDomain("a".repeat(253)), "a".repeat(253));

  assert.equal(normalizeIdleMinutes(undefined), DEFAULT_MIN_IDLE_MINUTES);
  assert.equal(normalizeIdleMinutes(Number.NaN), DEFAULT_MIN_IDLE_MINUTES);
  assert.equal(normalizeIdleMinutes(Number.POSITIVE_INFINITY), DEFAULT_MIN_IDLE_MINUTES);
  assert.equal(normalizeIdleMinutes("not-a-number"), DEFAULT_MIN_IDLE_MINUTES);
  assert.equal(normalizeIdleMinutes(0), MIN_IDLE_MINUTES_BOUND);
  assert.equal(normalizeIdleMinutes(45.9), 45);
  assert.equal(normalizeIdleMinutes(MAX_IDLE_MINUTES_BOUND + 50), MAX_IDLE_MINUTES_BOUND);
});

test("analyzeTabs supports Map activity tracking, pendingUrl, protected duplicate skipping, and tie-breaking", () => {
  const emptyFromNull = analyzeTabs(null);
  assert.equal(emptyFromNull.summary.totalTabs, 0);
  assert.deepEqual(emptyFromNull.domains, []);

  const now = 1_766_550_000_000;
  const oldMs = now - 90 * 60_000;
  const freshMs = now - 2 * 60_000;
  const lastActiveMap = new Map([
    [1, freshMs],
    [2, oldMs],
    [3, Number.NaN],
  ]);

  const tabs = [
    null,
    {
      id: 1,
      pendingUrl: "https://docs.example.com/guide?b=2&a=1&gclid=xyz&tag=z&tag=a",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: oldMs,
    },
    {
      id: 2,
      url: "https://docs.example.com/guide?tag=a&a=1&tag=z&b=2&utm_campaign=spring",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: oldMs,
    },
    {
      id: 3,
      url: "https://pinned.example.com/dashboard",
      active: true,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: oldMs,
    },
    {
      id: 4,
      url: "https://pinned.example.com/dashboard",
      active: false,
      pinned: true,
      audible: false,
      discarded: false,
      lastAccessed: oldMs,
    },
    {
      id: 5,
      url: "https://tie.example.com/page",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: oldMs,
    },
    {
      id: 6,
      url: "https://tie.example.com/page",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      lastAccessed: oldMs,
    },
  ];

  const analysis = analyzeTabs(tabs, {
    nowMs: now,
    minIdleMinutes: 30,
    lastActiveByTabId: lastActiveMap,
  });

  assert.equal(analysis.summary.totalTabs, 6);
  assert.deepEqual([...analysis.duplicateTabIds].sort((a, b) => a - b), [2, 6]);
  assert.equal(analysis.skippedProtectedDuplicateCount, 1);
  assert.ok(!analysis.inactiveTabIds.includes(1), "fresh Map timestamp overrides stale lastAccessed");
  assert.ok(analysis.inactiveTabIds.includes(2));

  const dupSelection = selectTabsForAction(
    tabs,
    { action: "close_duplicates" },
    { nowMs: now, lastActiveByTabId: lastActiveMap }
  );
  assert.deepEqual([...dupSelection.targetTabIds].sort((a, b) => a - b), [2, 6]);
  assert.equal(dupSelection.skippedProtectedCount, 1);

  assert.deepEqual(
    selectTabsForAction(tabs, { action: "close_domain_tabs", domain: "https://bad" }, { nowMs: now }),
    { targetTabIds: [], skippedProtectedCount: 0 }
  );
  assert.deepEqual(
    selectTabsForAction(tabs, { action: "close_domain_tabs", domain: "missing.example.com" }, { nowMs: now }),
    { targetTabIds: [], skippedProtectedCount: 0 }
  );
  assert.deepEqual(
    selectTabsForAction(tabs, { action: "unknown_opcode" }, { nowMs: now }),
    { targetTabIds: [], skippedProtectedCount: 0 }
  );
});

test("protocol helpers cover reconnect reset, Brave UA detection, ping/min_idle validation, and oversized result trimming", () => {
  assert.equal(detectChromiumBrowser("Mozilla/5.0 Brave/1.75 Chrome/131.0", false), "brave");
  assert.equal(detectChromiumBrowser("", false), "chrome");

  const reconnect = createNativeReconnectState({ initialDelayMs: 500, maxDelayMs: 4_000 });
  reconnect.beginConnect("hs-a");
  assert.equal(reconnect.recordDisconnect(""), 500);
  assert.equal(reconnect.snapshot().lastError, "Native host disconnected");
  assert.equal(reconnect.recordDisconnect("err"), 1_000);
  reconnect.resetForManualReconnect();
  assert.deepEqual(reconnect.snapshot(), {
    connected: false,
    nextDelayMs: 500,
    lastError: "err",
    pendingHandshakeId: null,
  });
  reconnect.beginConnect("hs-b");
  assert.equal(reconnect.confirmPong(null), true);
  assert.equal(reconnect.snapshot().connected, true);

  for (const nonObj of [null, undefined, "text", 123, []]) {
    const res = validateIncomingAction(nonObj);
    assert.equal(res.valid, false);
    assert.equal(res.requestId, null);
  }

  const circular = { type: "execute_action", request_id: "req-circ", action: "ping" };
  circular.self = circular;
  const circRes = validateIncomingAction(circular);
  assert.equal(circRes.valid, false);
  assert.equal(circRes.requestId, "req-circ");

  const pingDefault = validateIncomingAction({ type: "ping" });
  assert.equal(pingDefault.valid, true);
  assert.equal(pingDefault.command.requestId, "ping");
  assert.equal(pingDefault.command.action, "ping");

  const pingExplicit = validateIncomingAction({ type: "ping", request_id: "req-ping-1" });
  assert.equal(pingExplicit.valid, true);
  assert.equal(pingExplicit.command.requestId, "req-ping-1");

  const pingBadId = validateIncomingAction({ type: "ping", request_id: "bad id with spaces!" });
  assert.equal(pingBadId.valid, false);
  assert.equal(pingBadId.requestId, null);

  const missingReqId = validateIncomingAction({ type: "execute_action", action: "close_duplicates" });
  assert.equal(missingReqId.valid, false);
  assert.equal(missingReqId.requestId, null);

  const validIdle = validateIncomingAction({
    type: "execute_action",
    request_id: "req-idle-ok",
    action: "discard_inactive",
    min_idle_minutes: 60,
  });
  assert.equal(validIdle.valid, true);
  assert.equal(validIdle.command.minIdleMinutes, 60);

  for (const badIdle of [0, -10, 10081, 12.5, "abc"]) {
    const badIdleRes = validateIncomingAction({
      type: "execute_action",
      request_id: "req-idle-bad",
      action: "discard_inactive",
      min_idle_minutes: badIdle,
    });
    assert.equal(badIdleRes.valid, false);
    assert.equal(badIdleRes.requestId, "req-idle-bad");
  }

  const telemetry = buildTelemetryMessage(
    "unsupported-browser",
    {
      summary: {
        totalTabs: 10,
        activeTabs: -3,
        pinnedTabs: Number.NaN,
        audibleTabs: Number.POSITIVE_INFINITY,
        discardedTabs: 1,
        duplicateTabCount: 2,
        inactiveTabCount: 3,
      },
      domains: [
        { domain: "https://invalid-url", tabCount: 1 },
        { domain: "ok.example.com", tabCount: 4, duplicateCount: 9, inactiveCount: -1, closableCount: 2 },
      ],
    },
    1_766_550_000
  );
  assert.equal(telemetry.browser, "chrome");
  assert.equal(telemetry.active_tabs, 0);
  assert.equal(telemetry.pinned_tabs, 0);
  assert.equal(telemetry.audible_tabs, 0);
  assert.equal(telemetry.domains.length, 1);
  assert.equal(telemetry.domains[0].duplicate_count, 4);
  assert.equal(telemetry.domains[0].inactive_count, 0);

  const oversizedDomains = Array.from({ length: 1_100 }, (_, i) => ({
    domain: `d-${i}-${"a".repeat(220)}.example.com`,
    tab_count: 2,
    duplicate_count: 1,
    inactive_count: 0,
    closable_count: 1,
  }));
  const trimmedResult = buildActionResultMessage({
    requestId: "req-trim",
    browser: "unknown-browser",
    action: "close_duplicates",
    succeeded: true,
    affectedTabs: -5,
    skippedProtectedTabs: 2.9,
    summary: "s".repeat(700),
    error: "e".repeat(700),
    snapshot: { type: "telemetry_snapshot", browser: "chrome", domains: oversizedDomains },
  });
  assert.equal(trimmedResult.browser, "chrome");
  assert.equal(trimmedResult.affected_tabs, 0);
  assert.equal(trimmedResult.skipped_protected_tabs, 2);
  assert.equal(trimmedResult.summary.length, 512);
  assert.equal(trimmedResult.error.length, 512);
  assert.ok(trimmedResult.snapshot !== null);
  assert.ok(trimmedResult.snapshot.domains.length < oversizedDomains.length);
  assert.ok(utf8ByteLength(JSON.stringify(trimmedResult)) <= MAX_NATIVE_PAYLOAD_BYTES);

  const droppedSnapshot = buildActionResultMessage({
    requestId: "req-drop",
    browser: "arc",
    action: "ping",
    succeeded: true,
    affectedTabs: 0,
    skippedProtectedTabs: 0,
    summary: "ok",
    snapshot: { type: "telemetry_snapshot", blob: "z".repeat(MAX_NATIVE_PAYLOAD_BYTES + 1024), domains: [] },
  });
  assert.equal(droppedSnapshot.snapshot, null);
  assert.ok(utf8ByteLength(JSON.stringify(droppedSnapshot)) <= MAX_NATIVE_PAYLOAD_BYTES);
});

test("background worker resolves Brave via navigator.brave and degrades safely when storage or alarms fail", async () => {
  const braveEnv = createRichChromeEnv();
  const braveWorker = setupBackgroundWorker(braveEnv.chromeApi, {
    handshakeTimeoutMs: 200,
    navigator: {
      userAgent: "Mozilla/5.0 Chrome/131.0",
      brave: { isBrave: async () => true },
    },
  });
  try {
    const state = await braveEnv.sendPopupMessage({ type: "get_state" });
    assert.equal(state.browser, "brave");
    assert.equal(state.nativeConnected, true);
  } finally {
    braveWorker.destroy();
  }

  const fallbackEnv = createRichChromeEnv({
    sessionGetRejects: true,
    sessionSetRejects: true,
    localGetRejects: true,
    alarmsCreateRejects: true,
    sendMessageThrowsSync: true,
  });
  const fallbackWorker = setupBackgroundWorker(fallbackEnv.chromeApi, {
    handshakeTimeoutMs: 200,
    navigator: {
      userAgent: "Mozilla/5.0 Edg/130.0",
      brave: {
        isBrave: async () => {
          throw new Error("brave api unavailable");
        },
      },
    },
  });
  try {
    const state = await fallbackEnv.sendPopupMessage({ type: "get_state" });
    assert.equal(state.browser, "edge");
    assert.equal(state.idleMinutes, 30);
    assert.equal(state.nativeConnected, true);
  } finally {
    fallbackWorker.destroy();
  }
});

test("background worker hydrates state, prunes closed tabs, and executes all native host command paths", async () => {
  const now = Date.now();
  const twoHoursAgo = now - 120 * 60_000;
  const env = createRichChromeEnv({
    sessionStore: {
      browser_care_last_active_v1: { "1": twoHoursAgo, "999": twoHoursAgo },
    },
    localStore: {
      browser_care_idle_minutes_v1: 45,
    },
    tabs: [
      { id: -1, url: "https://skip.example.com", active: false, pinned: false, audible: false, discarded: false },
      { id: 1, url: "https://dup.example.com/item", active: true, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
      { id: 2, url: "https://dup.example.com/item?utm_source=feed", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
      { id: 3, url: "https://dup.example.com/item?fbclid=1", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
      { id: 4, url: "https://stale.example.com/a", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
      { id: 5, url: "https://stale.example.com/b", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
      { id: 6, url: "https://stale.example.com/c", active: false, pinned: false, audible: false, discarded: false, lastAccessed: twoHoursAgo },
      { id: 7, url: "https://domain.example.com/1", active: false, pinned: false, audible: false, discarded: false },
      { id: 8, url: "https://domain.example.com/2", active: false, pinned: true, audible: false, discarded: false, lastAccessed: twoHoursAgo },
    ],
    removeFailIds: [3],
    discardNullIds: [5],
    discardFailIds: [6],
  });

  const worker = setupBackgroundWorker(env.chromeApi, {
    handshakeTimeoutMs: 200,
    navigator: { userAgent: "Mozilla/5.0 Chrome/131.0" },
  });

  try {
    const state = await env.sendPopupMessage({ type: "get_state" });
    assert.equal(state.idleMinutes, 45);
    assert.equal(state.nativeConnected, true);
    assert.equal(env.sessionStore.browser_care_last_active_v1["999"], undefined, "stale tab ID must be pruned");
    assert.ok(env.sessionStore.browser_care_last_active_v1["7"] > 0, "tab without lastAccessed seeded with nowMs");

    const port = env.getActivePort();
    port.emitMessage({ type: "ack", request_id: "ack-1" });
    port.emitMessage("not-an-object");
    port.emitMessage({ type: "execute_action", request_id: "bad-opcode-1", action: "drop_all" });
    await delay(20);
    const invalidReply = port.posted.find((m) => m.request_id === "bad-opcode-1");
    assert.equal(invalidReply.succeeded, false);
    assert.equal(invalidReply.snapshot, null);
    assert.match(invalidReply.error, /Unknown action opcode/);

    port.emitMessage({ type: "ping", request_id: "native-ping-1" });
    await delay(20);
    const pingReply = port.posted.find((m) => m.request_id === "native-ping-1");
    assert.equal(pingReply.succeeded, true);
    assert.equal(pingReply.action, "ping");
    assert.equal(pingReply.summary, "Browser Care extension is alive");
    assert.equal(pingReply.snapshot.type, "telemetry_snapshot");

    port.emitMessage({ type: "execute_action", request_id: "native-dup-1", action: "close_duplicates" });
    await delay(25);
    const dupReply = port.posted.find((m) => m.request_id === "native-dup-1");
    assert.equal(dupReply.succeeded, true);
    assert.equal(dupReply.affected_tabs, 1);
    assert.equal(dupReply.skipped_protected_tabs, 1);
    assert.match(dupReply.summary, /Successfully closed 1 tab/);

    env.hooks.localSetRejects = true;
    port.emitMessage({
      type: "execute_action",
      request_id: "native-disc-1",
      action: "discard_inactive",
      min_idle_minutes: 30,
    });
    await delay(25);
    env.hooks.localSetRejects = false;
    const discReply = port.posted.find((m) => m.request_id === "native-disc-1");
    assert.equal(discReply.succeeded, true);
    assert.ok(discReply.affected_tabs >= 1);
    assert.ok(discReply.skipped_protected_tabs >= 2);
    assert.match(discReply.summary, /Successfully discarded/);

    port.emitMessage({
      type: "execute_action",
      request_id: "native-disc-empty",
      action: "discard_inactive",
      min_idle_minutes: 9999,
    });
    await delay(25);
    const emptyDiscReply = port.posted.find((m) => m.request_id === "native-disc-empty");
    assert.equal(emptyDiscReply.succeeded, true);
    assert.equal(emptyDiscReply.affected_tabs, 0);
    assert.equal(emptyDiscReply.summary, "No eligible tabs to discard");

    port.emitMessage({
      type: "execute_action",
      request_id: "native-dom-1",
      action: "close_domain_tabs",
      domain: "domain.example.com",
    });
    await delay(25);
    const domReply = port.posted.find((m) => m.request_id === "native-dom-1");
    assert.equal(domReply.succeeded, true);
    assert.equal(domReply.affected_tabs, 1);
    assert.equal(domReply.skipped_protected_tabs, 1);

    port.emitMessage({
      type: "execute_action",
      request_id: "native-dom-empty",
      action: "close_domain_tabs",
      domain: "none.example.com",
    });
    await delay(25);
    const domEmptyReply = port.posted.find((m) => m.request_id === "native-dom-empty");
    assert.equal(domEmptyReply.affected_tabs, 0);
    assert.equal(domEmptyReply.summary, "No eligible tabs to close");

    env.hooks.tabsQueryError = "tabs service crashed";
    port.emitMessage({ type: "execute_action", request_id: "native-err-1", action: "close_duplicates" });
    await delay(25);
    const errReply = port.posted.find((m) => m.request_id === "native-err-1");
    assert.equal(errReply.succeeded, false);
    assert.equal(errReply.error, "tabs service crashed");
    env.hooks.tabsQueryError = null;
  } finally {
    worker.destroy();
  }
});

test("background worker handles popup routes (set_idle_minutes, reconnect_native, execute_action) and error paths", async () => {
  const now = Date.now();
  const env = createRichChromeEnv({
    tabs: [
      { id: 10, url: "https://example.org/p", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 90 * 60_000 },
      { id: 11, url: "https://example.org/p", active: false, pinned: false, audible: false, discarded: false, lastAccessed: now - 10 * 60_000 },
    ],
  });
  const worker = setupBackgroundWorker(env.chromeApi, {
    handshakeTimeoutMs: 200,
    initialReconnectDelayMs: 60_000,
    navigator: { userAgent: "Mozilla/5.0 Chrome/131.0" },
  });

  try {
    await worker.awaitInitialHandshake(200);
    assert.equal(await env.sendPopupMessage(null), undefined);
    assert.equal(await env.sendPopupMessage({ type: "non_existent" }), undefined);

    const updatedIdle = await env.sendPopupMessage({ type: "set_idle_minutes", idleMinutes: 60 });
    assert.equal(updatedIdle.idleMinutes, 60);
    assert.equal(env.localStore.browser_care_idle_minutes_v1, 60);

    env.hooks.localSetRejects = true;
    const idleErr = await env.sendPopupMessage({ type: "set_idle_minutes", idleMinutes: 20 });
    assert.equal(idleErr.succeeded, false);
    assert.match(idleErr.error, /local set failed/);
    env.hooks.localSetRejects = false;

    env.hooks.tabsQueryError = "query offline";
    const getStateErr = await env.sendPopupMessage({ type: "get_state" });
    assert.equal(getStateErr.succeeded, false);
    assert.equal(getStateErr.error, "query offline");
    env.hooks.tabsQueryError = null;

    const invalidPopupAction = await env.sendPopupMessage({
      type: "execute_action",
      action: "close_domain_tabs",
      domain: "not a domain!",
    });
    assert.equal(invalidPopupAction.succeeded, false);
    assert.match(invalidPopupAction.error, /close_domain_tabs requires/);

    const popupAction = await env.sendPopupMessage({
      type: "execute_action",
      action: "close_duplicates",
    });
    assert.equal(popupAction.succeeded, true);
    assert.equal(popupAction.affectedTabs, 1);
    assert.equal(popupAction.nativeConnected, true);

    env.hooks.tabsQueryError = "tabs error during execute";
    const popupExecErr = await env.sendPopupMessage({
      type: "execute_action",
      action: "close_duplicates",
    });
    assert.equal(popupExecErr.succeeded, false);
    assert.equal(popupExecErr.error, "tabs error during execute");
    env.hooks.tabsQueryError = null;

    env.hooks.postMessageError = (msg) => {
      if (msg?.type === "telemetry_snapshot") {
        throw new Error("broken pipe on snapshot");
      }
    };
    const popupWriteFail = await env.sendPopupMessage({
      type: "execute_action",
      action: "ping",
    });
    assert.equal(popupWriteFail.succeeded, true);
    assert.equal(popupWriteFail.nativeConnected, false);
    assert.equal(popupWriteFail.nativeLastError, "broken pipe on snapshot");
    env.hooks.postMessageError = null;

    env.hooks.disconnectThrows = true;
    const reconnected = await env.sendPopupMessage({ type: "reconnect_native" });
    assert.equal(reconnected.ok, true);
    assert.equal(reconnected.nativeConnected, true);
    env.hooks.disconnectThrows = false;
  } finally {
    worker.destroy();
  }
});

test("background worker handles connectNative throws, postMessage errors, alarms, lifecycle, and debounced tab events", async () => {
  const env = createRichChromeEnv({
    connectNativeError: "native host binary missing",
    tabs: [
      { id: 20, url: "https://work.example.com/a", active: false, pinned: false, audible: false, discarded: false, lastAccessed: Date.now() },
    ],
  });
  const worker = setupBackgroundWorker(env.chromeApi, {
    handshakeTimeoutMs: 50,
    initialReconnectDelayMs: 25,
    maxReconnectDelayMs: 60,
    navigator: { userAgent: "Mozilla/5.0 Chrome/131.0" },
  });

  try {
    await delay(15);
    assert.equal(worker.getReconnectSnapshot().connected, false);
    assert.equal(worker.getReconnectSnapshot().lastError, "native host binary missing");

    env.hooks.connectNativeError = null;
    await delay(45);
    assert.equal(worker.getReconnectSnapshot().connected, true, "reconnect timer must recover connection");

    for (const fn of env.listeners.onAlarm) fn({ name: "unrelated_alarm" });
    const beforeAlarmPosts = env.getActivePort().posted.length;
    for (const fn of env.listeners.onAlarm) fn({ name: "ohmymac_browser_care_heartbeat" });
    await delay(20);
    assert.ok(env.getActivePort().posted.length > beforeAlarmPosts, "heartbeat alarm pushes telemetry when connected");

    const beforeTabPosts = env.getActivePort().posted.length;
    for (const fn of env.listeners.onActivated) fn({ tabId: 20 });
    for (const fn of env.listeners.onActivated) fn({ tabId: -1 });
    for (const fn of env.listeners.onCreated) fn({ id: 21 });
    for (const fn of env.listeners.onCreated) fn({ id: -5 });
    for (const fn of env.listeners.onUpdated) fn(20, { title: "ignored" });
    for (const fn of env.listeners.onUpdated) fn(20, { status: "complete" });
    for (const fn of env.listeners.onRemoved) fn(21);
    await delay(300);
    assert.ok(env.getActivePort().posted.length > beforeTabPosts, "debounced tab events push telemetry");

    env.hooks.postMessageError = (msg) => {
      if (msg?.type === "telemetry_snapshot") {
        throw new Error("telemetry write broken");
      }
    };
    for (const fn of env.listeners.onAlarm) fn({ name: "ohmymac_browser_care_heartbeat" });
    await delay(25);
    assert.equal(worker.getReconnectSnapshot().connected, false);
    assert.equal(worker.getReconnectSnapshot().lastError, "telemetry write broken");

    env.hooks.postMessageError = null;
    await delay(45);
    assert.equal(worker.getReconnectSnapshot().connected, true, "handlePortFailure timer must reconnect");

    env.hooks.postMessageError = () => {
      throw new Error("write failed on action result");
    };
    env.getActivePort().emitMessage({ type: "ping", request_id: "fail-write-1" });
    await delay(25);
    assert.equal(worker.getReconnectSnapshot().connected, false);

    env.hooks.postMessageError = (msg) => {
      if (msg?.type === "ping") {
        throw new Error("initial ping failed");
      }
    };
    worker.connectNativeHost();
    assert.equal(worker.getReconnectSnapshot().connected, false);
    assert.equal(worker.getReconnectSnapshot().lastError, "initial ping failed");

    env.hooks.postMessageError = null;
    for (const fn of env.listeners.onInstalled) fn();
    for (const fn of env.listeners.onStartup) fn();
    for (const fn of env.listeners.onAlarm) fn({ name: "ohmymac_browser_care_heartbeat" });
    await delay(35);
    assert.equal(worker.getReconnectSnapshot().connected, true);

    for (const fn of env.listeners.onUpdated) fn(20, { url: "https://work.example.com/b" });
  } finally {
    worker.destroy();
  }
});
