/**
 * OhMyMac Browser Care — MV3 Service Worker.
 *
 * Tracks local per-tab activity timestamps safely across service-worker cold starts,
 * verifies Native Messaging connectivity via ping/pong before resetting backoff,
 * avoids cold-start offline races via bounded initial handshake awaiting + live status push,
 * and executes local & desktop tab cleanup actions.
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
  createNativeReconnectState,
  detectChromiumBrowser,
  validateIncomingAction,
} from "./protocol.js";

const ALARM_NAME = "ohmymac_browser_care_heartbeat";
const STORAGE_KEY_LAST_ACTIVE = "browser_care_last_active_v1";
const STORAGE_KEY_IDLE_MINUTES = "browser_care_idle_minutes_v1";

export const INITIAL_HANDSHAKE_TIMEOUT_MS = 750;

/**
 * Race a promise against a bounded timeout while always clearing the timer on settlement.
 *
 * @param {Promise<unknown>} promise
 * @param {number} timeoutMs
 * @returns {Promise<void>}
 */
function raceWithTimeout(promise, timeoutMs) {
  if (timeoutMs <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, timeoutMs);
    Promise.resolve(promise)
      .catch(() => {})
      .finally(() => {
        clearTimeout(timer);
        resolve();
      });
  });
}

/**
 * Register MV3 service worker listeners and return lifecycle helpers (enabling deterministic unit tests).
 *
 * @param {typeof chrome} chromeApi
 * @param {{
 *   handshakeTimeoutMs?: number,
 *   initialReconnectDelayMs?: number,
 *   maxReconnectDelayMs?: number,
 *   navigator?: Navigator
 * }} [options]
 */
export function setupBackgroundWorker(chromeApi, options = {}) {
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? INITIAL_HANDSHAKE_TIMEOUT_MS;
  const nav = options.navigator ?? globalThis.navigator;
  const reconnectState = createNativeReconnectState({
    initialDelayMs: options.initialReconnectDelayMs,
    maxDelayMs: options.maxReconnectDelayMs,
  });

  let nativePort = null;
  let reconnectTimer = null;
  let handshakeSeq = 0;
  let pendingHandshake = null;
  let initPromise = null;
  let cachedLastActive = {};
  let configuredIdleMinutes = DEFAULT_MIN_IDLE_MINUTES;
  let telemetryTimer = null;
  let hydrationPromise = null;
  let destroyed = false;

  /**
   * Determine current Chromium browser variant using navigator metadata.
   */
  async function resolveBrowserKind() {
    let isBrave = false;
    try {
      if (nav?.brave && typeof nav.brave.isBrave === "function") {
        isBrave = Boolean(await nav.brave.isBrave());
      }
    } catch {
      isBrave = false;
    }
    return detectChromiumBrowser(nav?.userAgent ?? "", isBrave);
  }

  /**
   * Single-flight memoized hydration preventing cold-start handlers from clobbering session storage.
   */
  function ensureHydrated() {
    if (!hydrationPromise) {
      hydrationPromise = hydrateState();
    }
    return hydrationPromise;
  }

  /**
   * Hydrate session activity map and user idle threshold from extension storage.
   */
  async function hydrateState() {
    try {
      const sessionData = await chromeApi.storage.session.get(STORAGE_KEY_LAST_ACTIVE);
      if (sessionData && typeof sessionData[STORAGE_KEY_LAST_ACTIVE] === "object") {
        cachedLastActive = { ...sessionData[STORAGE_KEY_LAST_ACTIVE], ...cachedLastActive };
      }
    } catch {
      // Keep in-memory state if session storage is temporarily unavailable.
    }

    try {
      const localData = await chromeApi.storage.local.get(STORAGE_KEY_IDLE_MINUTES);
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
      await chromeApi.storage.session.set({ [STORAGE_KEY_LAST_ACTIVE]: cachedLastActive });
    } catch {
      // Session storage may be temporarily unavailable during service worker shutdown.
    }
  }

  /**
   * Record activity timestamp for a valid non-negative tab ID.
   */
  async function markTabActive(tabId) {
    if (!Number.isInteger(tabId) || tabId < 0) return;
    await ensureHydrated();
    cachedLastActive[String(tabId)] = Date.now();
    await persistLastActive();
  }

  /**
   * Query tabs, prune stale activity entries, and compute local analysis.
   */
  async function computeCurrentAnalysis(minIdleMinutes) {
    await ensureHydrated();
    const effectiveIdle =
      minIdleMinutes === undefined ? configuredIdleMinutes : normalizeIdleMinutes(minIdleMinutes);
    const tabs = await chromeApi.tabs.query({});
    const nowMs = Date.now();
    const liveIds = new Set();
    for (const tab of tabs) {
      if (!Number.isInteger(tab.id) || tab.id < 0) continue;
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
      minIdleMinutes: effectiveIdle,
      lastActiveByTabId: cachedLastActive,
    });
    return { tabs, analysis };
  }

  /**
   * Push a live native connectivity update to any open popup page without failing when none is open.
   */
  function broadcastNativeStatusChanged() {
    if (destroyed || typeof chromeApi.runtime?.sendMessage !== "function") return;
    const bridge = reconnectState.snapshot();
    try {
      const result = chromeApi.runtime.sendMessage({
        type: "native_status_changed",
        nativeConnected: bridge.connected,
        nativeLastError: bridge.lastError,
      });
      if (result && typeof result.catch === "function") {
        result.catch(() => {});
      }
    } catch {
      // Ignore when no popup or extension page is listening.
    }
  }

  /**
   * Create a deferred promise settled when the active handshake receives pong or disconnects.
   */
  function startPendingHandshake(handshakeId) {
    settlePendingHandshake(false);
    let settled = false;
    let resolveFn = null;
    const promise = new Promise((resolve) => {
      resolveFn = resolve;
    });
    pendingHandshake = {
      id: handshakeId,
      promise,
      settle(connected) {
        if (settled) return;
        settled = true;
        if (pendingHandshake && pendingHandshake.id === handshakeId) {
          pendingHandshake = null;
        }
        resolveFn(Boolean(connected));
      },
    };
  }

  /**
   * Resolve any in-flight handshake waiter cleanly.
   */
  function settlePendingHandshake(connected) {
    if (!pendingHandshake) return;
    const current = pendingHandshake;
    pendingHandshake = null;
    current.settle(connected);
  }

  /**
   * Wait up to `timeoutMs` for the initial cold-start (or active) native ping/pong handshake.
   */
  async function awaitInitialHandshake(timeoutMs = handshakeTimeoutMs) {
    if (reconnectState.snapshot().connected) return true;
    const boundMs = Math.max(0, Number(timeoutMs) || 0);
    const deadline = Date.now() + boundMs;

    const init = ensureInitialized();
    const initialSnapshot = reconnectState.snapshot();
    if (!nativePort && !initialSnapshot.connected && !initialSnapshot.lastError) {
      const remainingBeforeInit = deadline - Date.now();
      if (remainingBeforeInit > 0) {
        await raceWithTimeout(init, remainingBeforeInit);
      }
    }

    if (reconnectState.snapshot().connected) return true;

    const activeHandshake = pendingHandshake;
    if (activeHandshake) {
      const remaining = deadline - Date.now();
      if (remaining > 0) {
        await raceWithTimeout(activeHandshake.promise, remaining);
      }
    }
    return reconnectState.snapshot().connected;
  }

  /**
   * Send latest sanitized telemetry snapshot to the verified Native Messaging host.
   */
  async function pushTelemetrySnapshot() {
    const status = reconnectState.snapshot();
    if (!nativePort || !status.connected) return null;
    await ensureHydrated();
    const browser = await resolveBrowserKind();
    const { analysis } = await computeCurrentAnalysis(configuredIdleMinutes);
    const message = buildTelemetryMessage(browser, analysis);
    const port = nativePort;
    if (!port || !reconnectState.snapshot().connected) return null;
    try {
      port.postMessage(message);
    } catch (err) {
      handlePortFailure(port, err instanceof Error ? err.message : String(err));
    }
    return message;
  }

  /**
   * Debounce telemetry pushes during bursts of tab events.
   */
  function scheduleTelemetryPush() {
    if (destroyed) return;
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
    await ensureHydrated();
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

    if (command.action === "discard_inactive" && command.minIdleMinutes) {
      configuredIdleMinutes = normalizeIdleMinutes(command.minIdleMinutes);
      try {
        await chromeApi.storage.local.set({ [STORAGE_KEY_IDLE_MINUTES]: configuredIdleMinutes });
      } catch {
        // Non-fatal if local storage is temporarily unavailable.
      }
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
          await chromeApi.tabs.remove(tabId);
          delete cachedLastActive[String(tabId)];
          affectedCount += 1;
        } catch {
          skippedProtected += 1;
        }
      }
    } else if (command.action === "discard_inactive") {
      for (const tabId of selection.targetTabIds) {
        try {
          const discardedTab = await chromeApi.tabs.discard(tabId);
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
   * Cancel any queued reconnect timer cleanly.
   */
  function clearReconnectTimer() {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  /**
   * Transition a disconnected or broken port and schedule bounded exponential backoff.
   */
  function handlePortFailure(port, errorMessage) {
    if (nativePort !== port) return;
    nativePort = null;
    const delay = reconnectState.recordDisconnect(errorMessage);
    settlePendingHandshake(false);
    broadcastNativeStatusChanged();
    clearReconnectTimer();
    if (destroyed) return;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectNativeHost();
    }, delay);
  }

  /**
   * Connect to the OhMyMac Native Messaging host and require a `pong` handshake
   * before marking the bridge connected or resetting reconnect backoff.
   */
  function connectNativeHost() {
    if (destroyed || nativePort) return;
    clearReconnectTimer();
    try {
      const port = chromeApi.runtime.connectNative(NATIVE_HOST_NAME);
      handshakeSeq += 1;
      const handshakeId = `handshake-${Date.now()}-${handshakeSeq}`;
      nativePort = port;
      reconnectState.beginConnect(handshakeId);
      startPendingHandshake(handshakeId);

      port.onMessage.addListener((rawMessage) => {
        if (nativePort !== port) return;
        if (rawMessage && typeof rawMessage === "object" && rawMessage.type === "pong") {
          if (reconnectState.confirmPong(rawMessage.request_id)) {
            settlePendingHandshake(true);
            broadcastNativeStatusChanged();
            void pushTelemetrySnapshot();
          }
          return;
        }
        if (rawMessage && typeof rawMessage === "object" && rawMessage.type === "ack") {
          return;
        }

        const validation = validateIncomingAction(rawMessage);
        if (!validation.valid) {
          if (validation.requestId) {
            void resolveBrowserKind().then((browser) => {
              if (nativePort !== port) return;
              try {
                port.postMessage(
                  buildActionResultMessage({
                    requestId: validation.requestId,
                    browser,
                    action: typeof rawMessage?.action === "string" ? rawMessage.action : "ping",
                    succeeded: false,
                    affectedTabs: 0,
                    skippedProtectedTabs: 0,
                    summary: validation.error,
                    error: validation.error,
                    snapshot: null,
                  })
                );
              } catch {
                // Ignore write errors on closing port.
              }
            });
          }
          return;
        }

        void executeBrowserCareCommand(validation.command)
          .then((resultMessage) => {
            if (nativePort !== port) return;
            try {
              port.postMessage(resultMessage);
            } catch (err) {
              handlePortFailure(port, err instanceof Error ? err.message : String(err));
            }
          })
          .catch(async (err) => {
            if (nativePort !== port) return;
            const browser = await resolveBrowserKind();
            const msg = err instanceof Error ? err.message : String(err);
            try {
              port.postMessage(
                buildActionResultMessage({
                  requestId: validation.command.requestId,
                  browser,
                  action: validation.command.action,
                  succeeded: false,
                  affectedTabs: 0,
                  skippedProtectedTabs: 0,
                  summary: msg,
                  error: msg,
                  snapshot: null,
                })
              );
            } catch {
              // Ignore write errors on closing port.
            }
          });
      });

      port.onDisconnect.addListener(() => {
        const errMsg = chromeApi.runtime.lastError?.message ?? "Native host disconnected";
        handlePortFailure(port, errMsg);
      });

      try {
        port.postMessage({ type: "ping", request_id: handshakeId });
      } catch (err) {
        handlePortFailure(port, err instanceof Error ? err.message : String(err));
      }
    } catch (err) {
      nativePort = null;
      const delay = reconnectState.recordDisconnect(
        err instanceof Error ? err.message : String(err)
      );
      settlePendingHandshake(false);
      broadcastNativeStatusChanged();
      if (destroyed) return;
      clearReconnectTimer();
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        connectNativeHost();
      }, delay);
    }
  }

  /**
   * Single-flight initialization guard ensuring cold-start alarms & native connect run cleanly.
   */
  function ensureInitialized() {
    if (!initPromise) {
      initPromise = initializeWorker();
    }
    return initPromise;
  }

  /**
   * Initialize alarms, hydrated storage, and native host handshake.
   */
  async function initializeWorker() {
    await ensureHydrated();
    try {
      await chromeApi.alarms.create(ALARM_NAME, { periodInMinutes: 1 });
    } catch {
      // Ignore alarm registration failures in constrained runtimes.
    }
    connectNativeHost();
  }

  chromeApi.runtime.onInstalled.addListener(() => {
    void ensureInitialized().then(() => {
      if (!reconnectState.snapshot().connected && !nativePort) {
        connectNativeHost();
      }
    });
  });

  chromeApi.runtime.onStartup.addListener(() => {
    void ensureInitialized().then(() => {
      if (!reconnectState.snapshot().connected && !nativePort) {
        connectNativeHost();
      }
    });
  });

  chromeApi.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name !== ALARM_NAME) return;
    void ensureHydrated().then(() => {
      if (!reconnectState.snapshot().connected) {
        connectNativeHost();
      } else {
        void pushTelemetrySnapshot();
      }
    });
  });

  chromeApi.tabs.onActivated.addListener((info) => {
    void markTabActive(info.tabId).then(() => scheduleTelemetryPush());
  });

  chromeApi.tabs.onCreated.addListener((tab) => {
    if (Number.isInteger(tab.id) && tab.id >= 0) {
      void markTabActive(tab.id).then(() => scheduleTelemetryPush());
    }
  });

  chromeApi.tabs.onUpdated.addListener((_tabId, changeInfo) => {
    if (changeInfo.url || changeInfo.status === "complete" || changeInfo.discarded !== undefined) {
      scheduleTelemetryPush();
    }
  });

  chromeApi.tabs.onRemoved.addListener((tabId) => {
    void ensureHydrated()
      .then(() => {
        delete cachedLastActive[String(tabId)];
        return persistLastActive();
      })
      .then(() => scheduleTelemetryPush());
  });

  chromeApi.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message !== "object") return false;

    if (message.type === "get_state") {
      void Promise.all([awaitInitialHandshake(handshakeTimeoutMs), computeCurrentAnalysis()])
        .then(async ([, { analysis }]) => {
          const browser = await resolveBrowserKind();
          const bridge = reconnectState.snapshot();
          sendResponse({
            browser,
            nativeConnected: bridge.connected,
            nativeLastError: bridge.lastError,
            idleMinutes: configuredIdleMinutes,
            analysis,
          });
        })
        .catch((err) => {
          sendResponse({
            succeeded: false,
            error: err instanceof Error ? err.message : String(err),
          });
        });
      return true;
    }

    if (message.type === "set_idle_minutes") {
      void ensureHydrated()
        .then(async () => {
          configuredIdleMinutes = normalizeIdleMinutes(message.idleMinutes);
          await chromeApi.storage.local.set({ [STORAGE_KEY_IDLE_MINUTES]: configuredIdleMinutes });
          const { analysis } = await computeCurrentAnalysis(configuredIdleMinutes);
          void pushTelemetrySnapshot();
          const browser = await resolveBrowserKind();
          const bridge = reconnectState.snapshot();
          sendResponse({
            browser,
            nativeConnected: bridge.connected,
            nativeLastError: bridge.lastError,
            idleMinutes: configuredIdleMinutes,
            analysis,
          });
        })
        .catch((err) => {
          sendResponse({
            succeeded: false,
            error: err instanceof Error ? err.message : String(err),
          });
        });
      return true;
    }

    if (message.type === "reconnect_native") {
      clearReconnectTimer();
      if (nativePort) {
        const oldPort = nativePort;
        nativePort = null;
        try {
          oldPort.disconnect();
        } catch {
          // Ignore disconnect failure.
        }
      }
      reconnectState.resetForManualReconnect();
      connectNativeHost();
      void awaitInitialHandshake(handshakeTimeoutMs)
        .then(() => {
          const bridge = reconnectState.snapshot();
          sendResponse({
            ok: true,
            nativeConnected: bridge.connected,
            nativeLastError: bridge.lastError,
          });
        })
        .catch((err) => {
          sendResponse({
            ok: false,
            nativeConnected: false,
            nativeLastError: err instanceof Error ? err.message : String(err),
          });
        });
      return true;
    }

    if (message.type === "execute_action") {
      void ensureHydrated()
        .then(async () => {
          const validation = validateIncomingAction({
            type: "execute_action",
            request_id: `popup-${Date.now()}`,
            action: message.action,
            min_idle_minutes: message.minIdleMinutes ?? configuredIdleMinutes,
            domain: message.domain ?? null,
          });
          if (!validation.valid) {
            sendResponse({ succeeded: false, error: validation.error });
            return;
          }
          const result = await executeBrowserCareCommand(validation.command);
          const bridge = reconnectState.snapshot();
          if (nativePort && bridge.connected && result.snapshot) {
            try {
              nativePort.postMessage(result.snapshot);
            } catch (err) {
              handlePortFailure(nativePort, err instanceof Error ? err.message : String(err));
            }
          }
          const { analysis } = await computeCurrentAnalysis(configuredIdleMinutes);
          const updatedBridge = reconnectState.snapshot();
          sendResponse({
            succeeded: result.succeeded,
            affectedTabs: result.affected_tabs,
            skippedProtectedTabs: result.skipped_protected_tabs,
            summary: result.summary,
            browser: result.browser,
            nativeConnected: updatedBridge.connected,
            nativeLastError: updatedBridge.lastError,
            idleMinutes: configuredIdleMinutes,
            analysis,
          });
        })
        .catch((err) => {
          sendResponse({
            succeeded: false,
            error: err instanceof Error ? err.message : String(err),
          });
        });
      return true;
    }

    return false;
  });

  void ensureInitialized();

  return {
    awaitInitialHandshake,
    connectNativeHost,
    getReconnectSnapshot: () => reconnectState.snapshot(),
    destroy() {
      destroyed = true;
      clearReconnectTimer();
      if (telemetryTimer !== null) {
        clearTimeout(telemetryTimer);
        telemetryTimer = null;
      }
      settlePendingHandshake(false);
    },
  };
}

if (typeof globalThis.chrome !== "undefined" && globalThis.chrome?.runtime?.onMessage) {
  setupBackgroundWorker(globalThis.chrome);
}
