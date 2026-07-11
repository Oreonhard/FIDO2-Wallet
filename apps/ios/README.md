# PRFWallet iOS Foundation

This Swift package contains the native PRF provider boundary and the allowlisted
server verification payload builder. Deterministic providers exist only in the
`PRFWalletTests` target.

Run the native unit suite from the repository root. The wrapper resolves the
lowest installed, available iOS 18+ `iPhone 16` runtime to an explicit simulator
UUID before invoking `xcodebuild`, so the command does not depend on boot state or
Xcode's name-only destination preference:

```sh
./apps/ios/xcodebuild-prfwallet.sh test -scheme PRFWallet \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```
