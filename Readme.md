Kotlin + mbedtls integration
==========================


![Maven Central](https://img.shields.io/maven-central/v/io.github.open-coap/kotlin-mbedtls)
[![License](https://img.shields.io/badge/license-Apache%202.0-brightgreen.svg)](LICENSE)

Integration with mbedtls library to provide DTLS protocol into jvm ecosystem.

## Features:

- Precompiled mbedtls binaries for
  - linux (x64)
  - macos (intel and arm)
  - windows (x64)
- DTLS 1.2 client and server modes
- DTLS 1.2 CID support (RFC 9146)
  - Storing and restoring sessions
- Certificate and PSK authentication
- Micrometer integration
- Netty integration (client and server)

## Usage:

**Gradle**

```kotlin
dependencies {
  implementation("io.github.open-coap:kotlin-mbedtls:[VERSION]")
  // optional modules:
  implementation("io.github.open-coap:kotlin-mbedtls-metrics:[VERSION]")
  implementation("io.github.open-coap:kotlin-mbedtls-netty:[VERSION]")
}
```

**Maven**

```xml

<dependency>
    <groupId>io.github.open-coap</groupId>
    <artifactId>kotlin-mbedtls</artifactId>
    <version>[VERSION]</version>
</dependency>
```

DTLS client:

```kotlin
// create mbedtls SSL configuration with PSK credentials
val conf: SslConfig = SslConfig.client(
    PskAuth(
        pskId = "device-007",
        pskSecret = byteArrayOf(0x01, 0x02)
    )
)
// create client and initiate handshake
val client: DtlsTransmitter = DtlsTransmitter
    .connect(InetSocketAddress(InetAddress.getLocalHost(), 1_5684), conf, 6001)
    .get(10, TimeUnit.SECONDS)

// send and receive packets
val sendResult: CompletableFuture<Boolean> = client.send("hello")
val receive: CompletableFuture<ByteBuffer> = client.receive(timeout = Duration.ofSeconds(2))

// . . . 

// optionally, it is possible to save session before closing client, it could be later reloaded
// note: after saving session, it is not possible to is client
val storedSession: ByteArray = client.saveSession()
client.close()

// close SSL configuration:
// - make sure to close it before GC to avoid native memory leak
// - close it only after client is closed
conf.close()
```

## Supported OS

Precompiled:

- Linux (x86-64)
- Apple Mac (intel and arm)
- Windows (x86-64)

## Development

### Useful commands

- `./gradlew build -i`             compile and test
- `./gradlew publishToMavenLocal`  publish artifact to local maven repository
- `./gradlew currentVersion`       show current version
- `./gradlew ktlintFormat`         format kotlin files

- `./gradlew release`              create next tag in Git and push to origin
- `./gradlew currentVersion`       print current version
- `./gradlew dependencyUpdates`    determine which dependencies have updates
- `./gradlew useLatestVersions`    update dependencies to the latest available versions
- `./gradlew jmh`                  run benchmarks
- `./gradlew :kotlin-mbedtls:jmh -PjmhIncludes=benchmark.SslContextBenchmark.handshake_cert_ecdhe_ecdsa_with_aes_128_gcm` run specific benchmark

### Build mbedtls binaries

Linux (x86_64):

`./compileMbedtls.sh`

Mac (intel and arm):

`DLEXT=dylib OSARCH=darwin CMAKE_EXTRA='-DCMAKE_OSX_ARCHITECTURES=arm64;x86_64' ./compileMbedtls.sh`

Windows

- `docker run -it -v$(pwd):/work --rm dockcross/windows-static-x64 \
    sh -c "apt-get update && apt-get install -y python3-venv && \
    WINDOWS=1 \
    CMAKE_EXTRA='-DCMAKE_C_FLAGS=-D__USE_MINGW_ANSI_STDIO=0' \
    DLEXT=dll \
    OSARCH=win32-x86-64 \
    ./compileMbedtls.sh"`

Cross compiling for linux (x86_64):

- `docker run -it -v$(pwd):/work --rm dockcross/linux-x86_64-full ./compileMbedtls.sh`

### Versioning of mbedtls binaries

`mbedtls-lib` is versioned independently from the Kotlin modules via `mbedtlsLibVersion` in
`gradle.properties`, using `<mbedtls-version>.<packaging-revision>`.
Independent versioning also lets users provide their own `mbedtls-lib` artifact with ABI-compatible binaries.
Publishing changed binaries under an existing version fails because Maven Central artifacts are immutable.

- Updating mbedtls: bump the upstream version, e.g. `4.2.0.0` -> `4.3.0.0`.
- Rebuilding the same mbedtls version: bump the packaging revision, e.g. `4.2.0.0` -> `4.2.0.1`.

### Updating mbedtls

Updating is manual: each release needs its stored-session format checked by hand. The update is done when
`./gradlew check` is green with the new binaries.

1. Save the sessions of the current mbedtls version as a fixture, while its binaries are still in place:
   hex of `StoredSessionPair.cliSession` and `srvSession` in
   `kotlin-mbedtls/src/test/resources/stored-sessions/mbedtls-<current-version>.txt`, formatted like the existing ones.
2. In `compileMbedtls.sh`, set `MBEDTLS_VERSION` to the new release and `MBEDTLS_COMMIT` to the commit of its tag:
   `git ls-remote https://github.com/Mbed-TLS/mbedtls.git "refs/tags/v<version>" "refs/tags/v<version>^{}" | tail -n1 | cut -f1`
3. Regenerate `MbedtlsSizeOf.kt` with a local Linux (x86_64) build, see [Build mbedtls binaries](#build-mbedtls-binaries).
4. Push the branch. `compile-mbedtls.yml` builds all platforms (the macOS job runs only in `open-coap/kotlin-mbedtls`);
   replace the binaries with its artifacts: `rm -rf mbedtls-lib/bin && gh run download <run-id> --dir mbedtls-lib/bin`
5. In `gradle.properties`, bump `mbedtlsLibVersion` (see [Versioning](#versioning-of-mbedtls-binaries)), then set
   `mbedtlsLibBinariesSha256` to the value `./gradlew :mbedtls-lib:verifyBinariesHash` reports.
6. Compare the `mbedtls_ssl_context_save` serialisation of the previous and the new version. When it is identical,
   add an `Upgrade` step to `StoredSessionVersion.upgrades`; a changed format needs an upgrade that converts it.
   In `StoredSessionVersionTest`, load the new fixture and move the version assertions to the new release.
