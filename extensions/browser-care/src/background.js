/**
 * OhMyMac Browser Care — MV3 Service Worker.
 *
 * Tracks local per-tab activity timestamps, streams sanitized telemetry to the
 * OhMyMac Native Messaging host, and executes user/desktop cleanup actions.
 */

import {
  DEFAULT_MIN_IDLE_MINUTES,
  analyzeTabs,
  normalizeIdleMinutes,
  selectTabsForAction,
} from "./tab_analyzer.js";
import {
  NATIVE_HOST_NAME,
  buildActionResultMessage,
  buildTelemetryMessage,
  detectChromiumBrowser,
  validateIncomingAction,
} from "./protocol.js";

const ALARM_NAME = "ohmymac_browser_care_heartbeat";
const STORAGE_KEY_LAST_ACTIVE = "browser_care_last_active_v1";
const STORAGE_KEY_IDLE_MINUTES = "browser_care_idle_minutes_v1";
const INITIAL_RECONNECT_DELAY_MS = 1_000;
const MAX_RECONNECT_DELAY_MS = 30_000;

let nativePort = null;
let nativeConnected = false;
let nativeLastError = null;
let reconnectDelayMs = INITIAL_RECONNECT_DELAY_MS;
let reconnectTimer = null;
let cachedLastActive = {};
let configuredIdleMinutes = DEFAULT_MIN_IDLE_MINUTES;
let telemetryTimer = null;

/**
 * Determine current Chromium browser variant using navigator metadata.
 */
async function resolveBrowserKind() {
  let isBrave = false;
  try {
    if (globalThis.navigator?.brave && typeof globalThis.navigator.brave.isBrave === "function") {
      isBrave = Boolean(await globalThis.navigator.brave.isBrave());
    }
  } catch {
    isBrave = false;
  }
  return detectChromiumBrowser(globalThis.navigator?.userAgent ?? "", isBrave);
}

/**
 * Hydrate session activity map and user idle threshold from extension storage.
 */
async function hydrateState() {
  try {
    const sessionData = await chrome.storage.session.get(STORAGE_KEY_LAST_ACTIVE);
    if (sessionData && typeof sessionData[STORAGE_KEY_LAST_ACTIVE] === "object") {
      cachedLastActive = { ...sessionData[STORAGE_KEY_LAST_ACTIVE] };
    }
  } catch {
    cachedLastActive = {};
  }

  try {
    const localData = await chrome.storage.local.get(STORAGE_KEY_IDLE_MINUTES);
    if (localData && localData[STORAGE_KEY_IDLE_MINUTES] !== undefined) {
      configuredIdleMinutes = normalizeIdleMinutes(localData[STORAGE_KEY_IDLE_MINUTES]);
    }
  } catch {
    configuredIdleMinutes = DEFAULT_MIN_IDLE_MINUTES;
  }
}

/**
 * Persist updated tab activity map in session storage.
 */
async function persistLastActive() {
  try {
    await chrome.storage.session.set({ [STORAGE_KEY_LAST_ACTIVE]: cachedLastActive });
  } catch {
    // Session storage may be temporarily unavailable during service worker shutdown.
  }
}

/**
 * Record activity timestamp for a tab ID.
 */
async function markTabActive(tabId) {
  if (typeof tabId !== "number") return;
  cachedLastActive[String(tabId)] = Date.now();
  await persistLastActive();
}

/**
 * Query tabs, prune stale activity entries, and compute local analysis.
 */
async function computeCurrentAnalysis(minIdleMinutes = configuredIdleMinutes) {
  const tabs = await chrome.tabs.query({});
  const nowMs = Date.now();
  const liveIds = new Set();
  for (const tab of tabs) {
    if (typeof tab.id !== "number") continue;
    liveIds.add(String(tab.id));
    if (!cachedLastActive[String(tab.id)]) {
      cachedLastActive[String(tab.id)] =
        typeof tab.lastAccessed === "number" && tab.lastAccessed > 0 ? tab.lastAccessed : nowMs;
    }
  }
  for (const existingId of Object.keys(cachedLastActive)) {
    if (!liveIds.has(existingId)) {
      delete cachedLastActive[existingId];
    }
  }
  await persistLastActive();
  const analysis = analyzeTabs(tabs, {
    nowMs,
    minIdleMinutes,
    lastActiveByTabId: cachedLastActive,
  });
  return { tabs, analysis };
}

/**
 * Send latest sanitized telemetry snapshot to the desktop Native Messaging host.
 */
async function pushTelemetrySnapshot() {
  if (!nativePort || !nativeConnected) return null;
  const browser = await resolveBrowserKind();
  const { analysis } = await computeCurrentAnalysis(configuredIdleMinutes);
  const message = buildTelemetryMessage(browser, analysis);
  try {
    nativePort.postMessage(message);
  } catch (err) {
    nativeConnected = false;
    nativeLastError = err instanceof Error ? err.message : String(err);
    scheduleReconnect();
  }
  return message;
}

/**
 * Debounce telemetry pushes during bursts of tab events.
 */
function scheduleTelemetryPush() {
  if (telemetryTimer !== null) {
    clearTimeout(telemetryTimer);
  }
  telemetryTimer = setTimeout(() => {
    telemetryTimer = null;
    void pushTelemetrySnapshot();
  }, 250);
}

/**
 * Execute a validated Browser Care action against Chromium tabs.
 */
async function executeBrowserCareCommand(command) {
  const browser = await resolveBrowserKind();
  if (command.action === "ping") {
    const { analysis } = await computeCurrentAnalysis(configuredIdleMinutes);
    const snapshot = buildTelemetryMessage(browser, analysis);
    return buildActionResultMessage({
      requestId: command.requestId,
      browser,
      action: "ping",
      succeeded: true,
      affectedTabs: 0,
      skippedProtectedTabs: 0,
      summary: "Browser Care extension is alive",
      snapshot,
    });
  }

  const { tabs } = await computeCurrentAnalysis(command.minIdleMinutes);
  const selection = selectTabsForAction(tabs, command, {
    nowMs: Date.now(),
    lastActiveByTabId: cachedLastActive,
  });

  let affectedCount = 0;
  let skippedProtected = selection.skippedProtectedCount;

  if (command.action === "close_duplicates" || command.action === "close_domain_tabs") {
    for (const tabId of selection.targetTabIds) {
      try {
        await chrome.tabs.remove(tabId);
        delete cachedLastActive[String(tabId)];
        affectedCount += 1;
      } catch {
        skippedProtected += 1;
      }
    }
  } else if (command.action === "discard_inactive") {
    for (const tabId of selection.targetTabIds) {
      try {
        const discardedTab = await chrome.tabs.discard(tabId);
        if (discardedTab) {
          affectedCount += 1;
        } else {
          skippedProtected += 1;
        }
      } catch {
        skippedProtected += 1;
      }
    }
  }

  const { analysis: refreshed } = await computeCurrentAnalysis(configuredIdleMinutes);
  const snapshot = buildTelemetryMessage(browser, refreshed);
  const verb = command.action === "discard_inactive" ? "discarded" : "closed";
  const summary =
    affectedCount > 0
      ? `Successfully ${verb} ${affectedCount} tab(s)`
      : `No eligible tabs to ${verb === "discarded" ? "discard" : "close"}`;

  return buildActionResultMessage({
    requestId: command.requestId,
    browser,
    action: command.action,
    succeeded: true,
    affectedTabs: affectedCount,
    skippedProtectedTabs: skippedProtected,
    summary,
    snapshot,
  });
}

/**
 * Schedule a bounded-backoff Native Messaging reconnect attempt.
 */
function scheduleReconnect() {
  if (reconnectTimer !== null) return;
  const delay = reconnectDelayMs;
  reconnectDelayMs = Math.min(reconnectDelayMs * 2, MAX_RECONNECT_DELAY_MS);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNativeHost();
  }, delay);
}

/**
 * Connect (or reconnect) to the OhMyMac Native Messaging host process.
 */
function connectNativeHost() {
  if (nativePort) return;
  try {
    const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    nativePort = port;
    nativeConnected = true;
    nativeLastError = null;
    reconnectDelayMs = INITIAL_RECONNECT_DELAY_MS;

    port.onMessage.addListener((rawMessage) => {
      const validation = validateIncomingAction(rawMessage);
      if (!validation.valid) {
        return;
      }
      void executeBrowserCareCommand(validation.command).then((resultMessage) => {
        try {
          port.postMessage(resultMessage);
        } catch {
          nativeConnected = false;
        }
      });
    });

    port.onDisconnect.addListener(() => {
      const errMsg = chrome.runtime.lastError?.message ?? "Native host disconnected";
      nativePort = null;
      nativeConnected = false;
      nativeLastError = errMsg;
      scheduleReconnect();
    });

    void pushTelemetrySnapshot();
  } catch (err) {
    nativePort = null;
    nativeConnected = false;
    nativeLastError = err instanceof Error ? err.message : String(err);
    scheduleReconnect();
  }
}

/**
 * Initialize alarms, hydrated storage, and native host connection.
 */
async function initializeWorker() {
  await hydrateState();
  try {
    await chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 });
  } catch {
    // Ignore alarm registration failures in constrained test runtimes.
  }
  connectNativeHost();
}

chrome.runtime.onInstalled.addListener(() => {
  void initializeWorker();
});

chrome.runtime.onStartup.addListener(() => {
  void initializeWorker();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== ALARM_NAME) return;
  if (!nativeConnected) {
    connectNativeHost();
  } else {
    void pushTelemetrySnapshot();
  }
});

chrome.tabs.onActivated.addListener((info) => {
  void markTabActive(info.tabId).then(() => scheduleTelemetryPush());
});

chrome.tabs.onCreated.addListener((tab) => {
  if (typeof tab.id === "number") {
    void markTabActive(tab.id).then(() => scheduleTelemetryPush());
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url || changeInfo.status === "complete" || changeInfo.discarded !== undefined) {
    scheduleTelemetryPush();
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  delete cachedLastActive[String(tabId)];
  void persistLastActive().then(() => scheduleTelemetryPush());
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "get_state") {
    void computeCurrentAnalysis(configuredIdleMinutes).then(async ({ analysis }) => {
      const browser = await resolveBrowserKind();
      sendResponse({
        browser,
        nativeConnected,
        nativeLastError,
        idleMinutes: configuredIdleMinutes,
        analysis,
      });
    });
    return true;
  }

  if (message.type === "set_idle_minutes") {
    configuredIdleMinutes = normalizeIdleMinutes(message.idleMinutes);
    void chrome.storage.local
      .set({ [STORAGE_KEY_IDLE_MINUTES]: configuredIdleMinutes })
      .then(() => computeCurrentAnalysis(configuredIdleMinutes))
      .then(async ({ analysis }) => {
        void pushTelemetrySnapshot();
        const browser = await resolveBrowserKind();
        sendResponse({
          browser,
          nativeConnected,
          nativeLastError,
          idleMinutes: configuredIdleMinutes,
          analysis,
        });
      });
    return true;
  }

  if (message.type === "reconnect_native") {
    if (nativePort) {
      try {
        nativePort.disconnect();
      } catch {
        // Ignore disconnect failure.
      }
      nativePort = null;
    }
    reconnectDelayMs = INITIAL_RECONNECT_DELAY_MS;
    connectNativeHost();
    sendResponse({ ok: true, nativeConnected, nativeLastError });
    return false;
  }

  if (message.type === "execute_action") {
    const validation = validateIncomingAction({
      type: "execute_action",
      request_id: `popup-${Date.now()}`,
      action: message.action,
      min_idle_minutes: message.minIdleMinutes ?? configuredIdleMinutes,
      domain: message.domain ?? null,
    });
    if (!validation.valid) {
      sendResponse({ succeeded: false, error: validation.error });
      return false;
    }
    void executeBrowserCareCommand(validation.command).then(async (result) => {
      if (nativePort && nativeConnected && result.snapshot) {
        try {
          nativePort.postMessage(result.snapshot);
        } catch {
          nativeConnected = false;
        }
      }
      const { analysis } = await computeCurrentAnalysis(configuredIdleMinutes);
      sendResponse({
        succeeded: result.succeeded,
        affectedTabs: result.affected_tabs,
        skippedProtectedTabs: result.skipped_protected_tabs,
        summary: result.summary,
        analysis,
      });
    });
    return true;
  }

  return false;
});

void initializeWorker();
