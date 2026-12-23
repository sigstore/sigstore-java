[![Maven Central](https://maven-badges.sml.io/maven-central/dev.sigstore/sigstore-java/badge.svg)](https://maven-badges.sml.io/maven-central/dev.sigstore/sigstore-java)
[![javadoc](https://javadoc.io/badge2/dev.sigstore/sigstore-java/javadoc.svg)](https://javadoc.io/doc/dev.sigstore/sigstore-java)
[![CI](https://github.com/sigstore/sigstore-java/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/sigstore/sigstore-java/actions/workflows/ci.yaml)

# sigstore-java
A sigstore java client for interacting with sigstore infrastructure

You can file [issues directly](https://github.com/sigstore/sigstore-java/issues) on this project or
if you have any questions message us on the [sigstore#java](https://sigstore.slack.com/archives/C03239XUL92)
slack channel

## Minimum Requirements
* Java 11

## Usage

### Build plugins

For use directly with your java build. See [maven](https://github.com/sigstore/sigstore-java/tree/main/sigstore-maven-plugin) or [gradle](https://github.com/sigstore/sigstore-java/tree/main/sigstore-gradle)
build plugin specifics.

### Keyless Signing And Verification

#### Artifact Signing
```java
Path testArtifact = Paths.get("path/to/my/file.jar")

// sign using the sigstore public instance
var signer = KeylessSigner.builder().sigstorePublicDefaults().build();
Bundle result = signer.signFile(testArtifact);

// sigstore bundle format (serialized as <artifact>.sigstore.json)
String bundleJson = result.toJson();
```

##### ID Token
Signing will use identity tokens from these sources in the following order of priority:
- `SIGSTORE_JAVA_ID_TOKEN`: a raw token provided as an environment variable
- GitHub Actions: a token from github actions when the permission `idtoken: write` is set
- Interactive Web Flow: an broswer based oidc flow requiring user input

#### Artifact Verification

##### Get artifact and bundle
```java
Path artifact = Paths.get("path/to/my-artifact");

// import a json formatted sigstore bundle
Path bundleFile = Paths.get("path/to/my-artifact.sigstore.json");
Bundle bundle = Bundle.from(bundleFile, StandardCharsets.UTF_8);
```

##### Configure verification options
```java
// add certificate policy to verify the identity of the signer
VerificationOptions options = VerificationOptions.builder().addCertificateMatchers(
  CertificateMatcher.fulcio()
    .subjectAlternativeName(StringMatcher.string("test@example.com"))
    .issuer(StringMatcher.string("https://accounts.example.com"))
    .build());
```

##### Do verification
```java
try {
  // verify using the sigstore public instance
  var verifier = new KeylessVerifier.builder().sigstorePublicDefaults().build();
  verifier.verify(artifact, bundle, verificationOptions);
  // verification passed!
} catch (KeylessVerificationException e) {
  // verification failed
}
```

#### Attesting DSSE Payloads (only for testing on staging)
```java
String payload = "<some https://in-toto.io/Statement/v1 statement>"

// sign using the Sigstore stating instance with rekor v2 explicitly enabled
var signer = KeylessSigner.builder().sigstoreStagingDefaults().enableRekorV2(true).build();
var result = signer.attest(payload);

// sigstore bundle format (serialized as <attestation>.sigstore.json)
String bundleJson = result.toJson();
```

#### Verifying DSSE Bundles

sigstore-java doesn't create DSSE bundles on the public good infrastructure yet, but it can verify the signatures over them with the same
KeylessVerifier workflow detailed above. While sigstore-java inspects the [embedded payload](https://docs.sigstore.dev/about/bundle/#dsse)
to ensure the provided artifact is a subject in the [in-toto statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
it is not able to make any further assertions about the payload. Consumers of DSSE bundles should inspect
the embedded payload to verify extended attestation data using tools like [slsa-verifier](https://github.com/slsa-framework/slsa-verifier).

### Exploring the API

The public stable API is limited to [`dev.sigstore.KeylessSigner`](https://javadoc.io/doc/dev.sigstore/sigstore-java/latest/dev/sigstore/KeylessSigner.html) and [`dev.sigstore.KeylessVerifier`](https://javadoc.io/doc/dev.sigstore/sigstore-java/latest/dev/sigstore/KeylessVerifier.html) and the classes exposed by those APIs. Other classes in the library are subject to change without notice.

You can browse Javadoc at https://javadoc.io/doc/dev.sigstore/sigstore-java.

To build and view javadoc from the sources, use the following command:

```sh
$ ./gradlew javadoc
$ "my-favorite-browser" ./sigstore-java/build/docs/javadoc/index.html
```

## Distribution
`sigstore-(java|common|http|tuf|maven-plugin)` are signed with both PGP and sigstore.

#### PGP
| Version Range | Key Id | 
| ------------- | ------ |
| 1.X.X         | [2c02310024baae4b34976ffeac74a3385d0e3252](https://keyserver.ubuntu.com/pks/lookup?search=2c02310024baae4b34976ffeac74a3385d0e3252&fingerprint=on&op=index) |
| 2.X.X         | [300b49c14dfa7e0ad9d8515400e008229f5daf37](https://keyserver.ubuntu.com/pks/lookup?search=300b49c14dfa7e0ad9d8515400e008229f5daf37&fingerprint=on&op=index) |

#### Sigstore
| Version Range | Issuer | Signer Id |
| ------------- | --------- | ------ |
| 1.0.0 - 2.X.X | https://token.actions.githubusercontent.com | https://github.com/sigstore/sigstore-java/.github/workflows/release-sigstore-java-from-tag.yaml@refs/tags/vX.X.X |

## Building locally

Building requires **Java 21** to run Gradle, even though the main code stays Java 11
compatible and tests target Java 17. Point `JAVA_HOME` at a Java 21 install and run:
```
./gradlew build
```

Some tests start a local [fulcio](https://github.com/sigstore/fulcio) server, so
install it on your `PATH` first:
```
go install github.com/sigstore/fulcio@main
```

## Troubleshooting

To ensure maximum compatibility with the public Sigstore infrastructure,
ensure you are using the latest release of sigstore-java.

### Common issues

1. ```
   Cannot verify bundles with timestamp verification material
   ```
   means an upgrade is necessary to verify this signature bundle as 
   Rekor v2 log entries require external timestamps and can only be
   verified by sigstore-java 2.0.0 or higher.
1. ```
   Cannot verify DSSE signature based bundles
   ```
   DSSE validation was introduced in sigstore-java 1.3.0, so older
   versions may throw this error.
1. ```
   Returned log entry was inconsistent with request
   ```
   While this can be a legitimate error stemming from misconfigured
   infrastructure, it can also happen due to irregularities in handling
   line endings (`\r\n`) on Windows for sigstore-java 1.x.x. Upgrading
   to 2.0.0 or higher should solve this problem.
1. Offline verification is unsupported. By default, sigstore-java
   checks for updates of the trusted key material when verifying and
   you may encounter errors like:
   ```
   TUF repo failed to update
   ```
   While this is not recommended when using public sigstore infrastructure, 
   you can configure the KeylessVerifier to run in "offline" mode by
   programmatically configuring a `SigstoreTrustedRoot` (cached or custom) to
   bypass querying the TUF repository.
1. Offline signing is unsupported and there are no workarounds.

### My problem is something else

Please [open an issue](https://github.com/sigstore/sigstore-java/issues/new) or ask
in the [#java](https://app.slack.com/client/T01CP44M5K9/C03239XUL92) slack channel.
