---
name: browser-extension-guard
description: Harden Chrome/Firefox Manifest V3 extensions and Electron/Tauri desktop apps against nodeIntegration RCE, disabled contextIsolation, overly broad <all_urls> permissions, unsafe CSP and unvalidated IPC/external messaging.
---

# Browser Extension & Desktop App Guard

Many vibe coders build Chrome Extensions or Electron/Tauri desktop wrappers with AI assistants. A single insecure Electron `webPreferences` flag or wildcard extension permission turns a simple XSS into full local Remote Code Execution (RCE) or universal browsing hijacking.

## When to Activate
- Repositories containing Electron (`electron`, `BrowserWindow`, `ipcMain`), Tauri (`tauri.conf.json`), or browser extension manifests (`manifest.json` with `manifest_version`).

## Mandatory Checks

### 1. Electron `BrowserWindow` Sandbox Hardening
Every Electron renderer window MUST enforce strict process isolation:
- **Vulnerable:** `new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, webSecurity: false } })`
- **Secure:** Set `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, and `webSecurity: true`, exposing only narrow, schema-validated IPC functions via `contextBridge.exposeInMainWorld`.
- Validate sender origins on `ipcMain.handle` and block untrusted `shell.openExternal(url)` calls (allow only `https://` URLs, never `file://` or `smb://`).

### 2. Browser Extension Least-Privilege Permissions
- Avoid broad `"<all_urls>"`, `"*://*/*"`, or unnecessary `"tabs"`/`"cookies"` permissions in `manifest.json`; request `activeTab` or narrow host patterns instead.
- Never include `'unsafe-eval'` or remote script URLs inside `content_security_policy`.

### 3. Extension Messaging & Storage Isolation
- Validate `sender.id` and `sender.origin` in `chrome.runtime.onMessage` / `onMessageExternal` handlers.
- Do not inject untrusted page DOM text into extension popups via `innerHTML`, and avoid storing long-lived private API keys in extension storage accessible to compromised web contexts.

## Mapped Scanner Rules
- `GTV-036` (`CRITICAL`): Insecure Electron `webPreferences` (`nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`) or overly broad Chrome extension `<all_urls>` / `unsafe-eval` CSP

## Verification Checklist
- [ ] Electron windows enforce `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, and `webSecurity: true`
- [ ] IPC handlers and `shell.openExternal` strictly validate inputs and allowed schemes
- [ ] Browser extension manifests use minimal host permissions and strict CSP without `unsafe-eval`
