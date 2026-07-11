# PRFWallet Android Foundation

This Android library contains the native PRF provider boundary and the allowlisted
server verification payload builder. Deterministic providers exist only in the
unit-test source set.

Run the native unit suite from the repository root. The root wrapper delegates to
this Gradle build, selects an installed JDK 17 on macOS, and discovers the default
macOS Android SDK when the standard environment variables are absent:

```sh
./gradlew :apps:android:testDebugUnitTest
```

Set `PRF_WALLET_JAVA_HOME` or `PRF_WALLET_ANDROID_HOME` to override that discovery.
