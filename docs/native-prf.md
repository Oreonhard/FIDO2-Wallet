# Native PRF

## OS Provider Trust

Native wallet code depends on the iOS and Android platform credential provider stacks for passkey storage, authenticator user verification, RP ID or origin binding, and WebAuthn PRF extension execution. The app must treat provider availability as an environmental condition and must not replace a missing provider with a server-side key derivation path.

## iOS Smoke Setup

Fake mode verifies the script contract and evidence format:

```bash
./scripts/qa/ios-prf-smoke.sh --fake \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-ios-fake.txt
```

Real mode requires a capable device or simulator, RP ID, origin, and Associated Domains entry:

```bash
IOS_PRF_SMOKE_DEVICE_ID="$IOS_PRF_SMOKE_DEVICE_ID" \
IOS_PRF_SMOKE_RP_ID="$IOS_PRF_SMOKE_RP_ID" \
IOS_PRF_SMOKE_ORIGIN="$IOS_PRF_SMOKE_ORIGIN" \
IOS_PRF_SMOKE_ASSOCIATED_DOMAIN="$IOS_PRF_SMOKE_ASSOCIATED_DOMAIN" \
./scripts/qa/ios-prf-smoke.sh --real \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-ios-real.txt
```

The iOS entitlement template is `apps/ios/PRFWallet/AssociatedDomains.template.entitlements`. Production builds must replace template values with the deployed `webcredentials:` domain.

## Android Smoke Setup

Fake mode verifies the script contract and evidence format:

```bash
./scripts/qa/android-prf-smoke.sh --fake \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-android-fake.txt
```

Real mode requires a connected capable device, RP ID, origin, Android package name, and signing certificate SHA-256 fingerprint:

```bash
ANDROID_PRF_SMOKE_SERIAL="$ANDROID_PRF_SMOKE_SERIAL" \
ANDROID_PRF_SMOKE_RP_ID="$ANDROID_PRF_SMOKE_RP_ID" \
ANDROID_PRF_SMOKE_ORIGIN="$ANDROID_PRF_SMOKE_ORIGIN" \
ANDROID_PRF_SMOKE_PACKAGE="$ANDROID_PRF_SMOKE_PACKAGE" \
ANDROID_PRF_SMOKE_SHA256_CERT="$ANDROID_PRF_SMOKE_SHA256_CERT" \
./scripts/qa/android-prf-smoke.sh --real \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-android-real.txt
```

The Android template is `apps/android/digital-asset-links.template.json`.

## Associated Domains and Digital Asset Links

The server hosts:

- `/.well-known/apple-app-site-association`
- `/.well-known/assetlinks.json`

Production checks must reject placeholder domains, package names, app IDs, and certificate fingerprints. The native provider can decline PRF operations when domain binding does not match the app and deployed origin.

## DEVICE_UNAVAILABLE Handling

`DEVICE_UNAVAILABLE` is a valid smoke outcome only when the script records the exact missing environment keys or provider/device requirement. It is not a pass for real-device behavior, and operators must not rewrite it as a successful provider proof.
