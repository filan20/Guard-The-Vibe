---
name: mobile-app-guard
description: Harden vibe-coded Expo, React Native and Flutter mobile apps against insecure token storage (AsyncStorage/SharedPreferences), bundled secrets, deep-link hijacking, Android backup leaks and cleartext traffic.
---

# Mobile App Security Guard (Expo / React Native / Flutter)

Vibe-coded mobile apps built with Expo, React Native, or Flutter often carry web habits directly onto mobile devices—storing JWTs in unencrypted preferences, embedding private API keys inside the APK/IPA bundle, or leaving debug/cleartext Android and iOS flags enabled.

## When to Activate
- Repositories containing `app.json` / `app.config.*` (Expo), `react-native`, `pubspec.yaml` (Flutter), `AndroidManifest.xml`, or iOS `Info.plist`.

## Mandatory Checks

### 1. Hardware-Backed Secure Token Storage
Never store access tokens, refresh tokens, PINs, or secrets in unencrypted `AsyncStorage` (React Native) or `SharedPreferences` (Flutter/Android):
- **Vulnerable:** `await AsyncStorage.setItem("auth_token", jwt);`
- **Secure:** Use `expo-secure-store` / `react-native-keychain` (React Native/Expo) or `flutter_secure_storage` (Flutter) backed by iOS Keychain and Android Keystore.

### 2. Zero Private Secrets in Client Bundles
- Treat every value inside `EXPO_PUBLIC_*`, `.env` bundled into JS, or Flutter `--dart-define` as **publicly extractable** by anyone unzipping the APK/IPA.
- Keep AI provider keys, payment secret keys, and database credentials exclusively on your backend API.

### 3. Deep Link & Universal Link Validation
- Validate incoming deep-link hosts, paths, and query parameters (`myapp://callback?...`) before navigating or accepting OAuth tokens; prefer verified **Android App Links** and **iOS Universal Links** (`https://`) over custom URL schemes that malicious apps can hijack.

### 4. Android & iOS Platform Manifest Hardening
- **Android (`AndroidManifest.xml`):**
  - Set `android:allowBackup="false"` (or configure strict backup rules excluding auth/database files).
  - Set `android:usesCleartextTraffic="false"` to enforce HTTPS in production.
  - Avoid exporting internal Activities/Services/BroadcastReceivers (`android:exported="false"`) unless required.
- **iOS (`Info.plist`):**
  - Do not set `NSAllowsArbitraryLoads` to `<true/>` in production (breaks App Transport Security).

## Mapped Scanner Rules
- `GTV-033` (`HIGH`): Insecure mobile token storage (`AsyncStorage` / `SharedPreferences`) or unsafe Android/iOS manifest settings (`allowBackup`, `usesCleartextTraffic`, `NSAllowsArbitraryLoads`)

## Verification Checklist
- [ ] All tokens and sensitive session data use Keychain/Keystore (`expo-secure-store` / `flutter_secure_storage`)
- [ ] Zero private API or database secrets are bundled inside the mobile app build
- [ ] Production manifests disable cleartext HTTP traffic, unencrypted backups, and wildcard ATS bypasses
