import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  analyzeTabs,
  normalizeIdleMinutes,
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
