# OhMyMac Browser Care Extension (Manifest V3)

Local-only Chromium tab governance and Native Messaging bridge for **Google Chrome**, **Arc**, **Microsoft Edge**, and **Brave**.

## Privacy Guarantees / 隐私安全承诺

- **Zero Content Scripts**: No scripts are ever injected into any webpage.
- **Minimal Permissions**: Uses only `tabs`, `nativeMessaging`, `alarms`, and `storage`. Never requests `cookies`, `scripting`, `webRequest`, `history`, `bookmarks`, or `<all_urls>`.
- **URL Scrubbing**: Usernames, passwords, query strings (`?token=...`), and fragments (`#secret`) are strictly stripped before deduplication; only aggregate counts and sanitized domains cross Native Messaging IPC.
- **Protected Tabs**: Active, pinned, audible, and internal browser tabs (`chrome://`, `arc://`, `edge://`, `brave://`, `about:`, `file://`, `chrome-extension://`) are never closed or discarded.

## Setup Instructions / 安装与桌面端联动步骤

1. Open your Chromium browser's extensions page:
   - Chrome: `chrome://extensions`
   - Arc: `arc://extensions`
   - Edge: `edge://extensions`
   - Brave: `brave://extensions`
2. Enable **Developer mode** (开发者模式) and click **Load unpacked** (加载已解压的扩展程序).
3. Select this folder: `extensions/browser-care/`.
4. Copy the generated 32-character Extension ID (`[a-p]{32}`).
5. Register the Native Messaging Host in **OhMyMac › Performance › Browser Care › Native Host Setup**, or via CLI:

```bash
omm browser-care install-host --extension-id <32-char-extension-id> --browser all
omm browser-care status
```
