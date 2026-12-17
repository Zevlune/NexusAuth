# Demo.Mobile Release Credential Acceptance

This checklist verifies how the Demo.Mobile release artifact stores and restores
its BFF session token. Run it only in an isolated local environment with
fictional subjects and tokens. Do not use production or shared services, real
credentials, or release publishing.

## Configuration

- App: `nexusauth-demo-mobile` version `1.0.0`
- Stack: Expo SDK `55`, React Native `0.83`
- Storage key: `nexusauth.sessionToken`
- iOS Keychain service: `nexusauth.demo.session`
- iOS accessibility: `WHEN_UNLOCKED_THIS_DEVICE_ONLY`
- Android plugin: `expo-secure-store` with `configureAndroidBackup: true`
- Build scope: local iOS/Android release configuration only, with no App Store,
  TestFlight, Play, or EAS upload

The Mobile backend keeps OAuth access and refresh tokens on the server. The app
stores only the BFF session token, so clearing that token ends the app's local
session.

## Expected Lifecycle

| Scenario | Expected result |
| --- | --- |
| Logout | `deleteSessionToken` removes the SecureStore entry; reopening the app stays logged out. Provider revocation is best effort and does not block local deletion. |
| Account switch | The app has one session slot. Logout must clear the previous user before another account signs in; a new token is written only after callback exchange and profile validation succeed. |
| Uninstall and reinstall | Android uninstall deletes app data and SecureStore. iOS Keychain items can survive app uninstall; on reinstall the token is restored only if the local backend still accepts `/api/mobile/profile`, a `401` deletes it, and a network failure leaves it for retry. |
| Backup and restore | Backup must not restore the session token. iOS `THIS_DEVICE_ONLY` items are excluded from backup; Android backup/data-extraction rules must exclude the SecureStore shared preferences. |
| Device migration | The session token must not migrate to another device. iOS `THIS_DEVICE_ONLY` items are not migrated; Android Keystore-backed values are non-exportable and backup rules exclude them. A target device must start logged out. |

## Release Artifact Checks

Run these checks in a disposable checkout after native projects are generated
from the release configuration. Record `true`, `false`, or `not verified` for
each item; do not paste tokens or full device identifiers.

1. iOS signed entitlements: inspect the built app with
   `codesign -d --entitlements :- <DemoMobile.app>`. Confirm Keychain access is
   limited to the app's own default group
   (`$(AppIdentifierPrefix)com.nexusauth.demo.mobile`) and contains no shared
   Keychain access group.
2. iOS storage configuration: confirm the release JS bundle uses the
   `nexusauth.demo.session` service and `WHEN_UNLOCKED_THIS_DEVICE_ONLY`, and
   confirm no alternate storage key is used.
3. Android merged release manifest: confirm the release manifest is not
   debuggable and references both backup rules and data-extraction rules.
4. Android backup exclusion: inspect the referenced XML resources and confirm
   the `SecureStore` shared preferences are excluded from cloud backup and
   device-to-device transfer.
5. Build identity: record platform version, device or simulator model, release
   build variant, commit SHA, and artifact checksum. Do not record the token.

## Isolated Runtime Checks

Use one isolated simulator/emulator or test device per platform and a fictional
session issued by the local demo backend. Mark a scenario `not verified` when the
required device or platform capability is unavailable.

| Check | Expected | iOS | Android |
| --- | --- | --- | --- |
| Fresh install has no stored session | App opens logged out | not verified | not verified |
| Login stores one fictional session token | Reopen/profile succeeds | not verified | not verified |
| Logout clears SecureStore and UI state | Reopen stays logged out | not verified | not verified |
| Account switch removes the previous user | Only the second fictional user appears | not verified | not verified |
| Uninstall/reinstall behavior | Matches the lifecycle above; stale token is rejected or cleared | not verified | not verified |
| Backup restore on a second isolated target | Target starts logged out | not verified | not verified |
| Device migration or equivalent transfer | Target starts logged out | not verified | not verified |

## Verification Record

| Date | Platform and version | Device/simulator | Release build | Result |
| --- | --- | --- | --- | --- |
| 2026-12-15 | Source/config review (Expo SDK 55 / React Native 0.83) | None | Unbuilt source configuration | `true`: SecureStore options and Android backup exclusion configured. **Not verified**: release manifests/entitlements and isolated-device runtime scenarios. |

Record only boolean outcomes and build metadata. Never store real tokens,
cookies, personal data, or screenshots containing session material.
