# Changelog

All notable changes to `sigstore-java` will be documented in this file. For a full list of changes, see the
changelog in [Releases](https://github.com/sigstore/sigstore-java/releases).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

All versions prior to 1.0.0 are untracked


## [Unreleased]

# [3.0.0-rc1] - 2026-12-23

## Added
- Publish `sigstore-tuf` (along with `sigstore-common` and `sigstore-http`) as standalone Maven artifacts: https://github.com/sigstore/sigstore-java/pull/1288, https://github.com/sigstore/sigstore-java/pull/1289, https://github.com/sigstore/sigstore-java/pull/1330
- Support ECDSA P-384 and P-521 keys in verification and ECDSA P-384 and ML-DSA keys in `sigstore-tuf`: https://github.com/sigstore/sigstore-java/pull/1357, https://github.com/sigstore/sigstore-java/pull/1365, https://github.com/sigstore/sigstore-java/pull/1366, https://github.com/sigstore/sigstore-java/pull/1369
- Match DSSE in-toto subject digests across SHA-256, SHA-384, and SHA-512 instead of requiring the signing key's hash algorithm: https://github.com/sigstore/sigstore-java/pull/1378
- Accept signing configs without a TSA config and allow skipping OIDC token verification in `WebOidcClient` / `OidcClients`: https://github.com/sigstore/sigstore-java/pull/1362, https://github.com/sigstore/sigstore-java/pull/1364

## Changed
- `sigstore-tuf` is no longer a transitive compile dependency of `sigstore-java`; `SigstoreTufClient` moved to `dev.sigstore.trustroot.tuf` (using `TufRootProvider` and requiring an explicit `tufCacheLocation` for standalone mirrors), and `JsonParseException` moved to `dev.sigstore.common.json`: https://github.com/sigstore/sigstore-java/pull/1288, https://github.com/sigstore/sigstore-java/pull/1289, https://github.com/sigstore/sigstore-java/pull/1372, https://github.com/sigstore/sigstore-java/pull/1374, https://github.com/sigstore/sigstore-java/pull/1377
- Trust root and signing config parsing now require `validFor.start` and throw `SigstoreConfigurationException` if missing: https://github.com/sigstore/sigstore-java/pull/1371

## Fixed
- Support `Path` inputs on non-default `FileSystem`s (e.g., `zipfs`) in `KeylessSigner` and `KeylessVerifier`: https://github.com/sigstore/sigstore-java/pull/1383, https://github.com/sigstore/sigstore-java/pull/1385
- Compute DSSE PAE from raw bytes and ignore empty-string SETs in bundles: https://github.com/sigstore/sigstore-java/pull/1333, https://github.com/sigstore/sigstore-java/pull/1391
- Fix TUF partial-refresh staleness, metadata expiry checks, and corrupt-cache recovery: https://github.com/sigstore/sigstore-java/pull/1358, https://github.com/sigstore/sigstore-java/pull/1360
- Validate Fulcio certificate chains at verified signing time(s) and enforce Fulcio X.509 certificate profile checks: https://github.com/sigstore/sigstore-java/pull/1346, https://github.com/sigstore/sigstore-java/pull/1389
- Verify Rekor v1 `dsse:0.0.1` entry certificates match the bundle leaf certificate and validate full EC curve parameters: https://github.com/sigstore/sigstore-java/pull/1363, https://github.com/sigstore/sigstore-java/pull/1386

# [2.4.0] - 2026-10-21

## Fixed
- Check Rekor log validity at SET integrated time: https://github.com/sigstore/sigstore-java/pull/1299
- Match inclusion proof and checkpoint verification exact to spec: https://github.com/sigstore/sigstore-java/pull/1300
- Handle invalid base64 and hex encodings in Rekor verification and parsing: https://github.com/sigstore/sigstore-java/pull/1298

# [2.3.0] - 2026-09-08

## Added
- Allow verifying bundles without transparency-log entries (for private deployments), relying on signed RFC 3161 timestamps: https://github.com/sigstore/sigstore-java/pull/1252
- Add Automatic-Module-Name to sigstore-java: https://github.com/sigstore/sigstore-java/pull/1269
- Support Gradle Project Isolation in the Gradle plugin: https://github.com/sigstore/sigstore-java/pull/1246

## Fixed
- Handle 409 responses from Rekor: https://github.com/sigstore/sigstore-java/pull/1266

# [2.2.0] - 2026-06-10

## Added
- Users can now use environment variable `SIGSTORE_JAVA_ID_TOKEN` to pass in a raw token to the signer: https://github.com/sigstore/sigstore-java/pull/1204
- Support more signing algorithms from the registry: https://github.com/sigstore/sigstore-java/pull/1197, https://github.com/sigstore/sigstore-java/pull/1198

## Changed
- DSSE types logged with rekor v2 will use `hashedrekord` as the log entry type, the `dsse` log type is no longer in use for rekor v2: https://github.com/sigstore/sigstore-java/pull/1202

# [2.1.0] - 2026-05-21

## Added
- Add HTTP Fulcio client: https://github.com/sigstore/sigstore-java/pull/1176

## Fixed
- Re-add and enhance SET verification in KeylessVerifier: https://github.com/sigstore/sigstore-java/pull/1185


# [2.0.0] - 2025-11-20

## Added
- GA support for Rekor V2 based logs
- Add support for creating and uploading DSSE attestations: https://github.com/sigstore/sigstore-java/pull/1084

## Changed
- Json operations wrapped to produce checked exceptions: https://github.com/sigstore/sigstore-java/pull/1115


# [2.0.0-rc2] - 2025-10-21

## Fixed
- Fix TUF snapshot version rollback case: https://github.com/sigstore/sigstore-java/pull/1061
- Fix userAgent string in requests: https://github.com/sigstore/sigstore-java/pull/1066
- Handle parsing/format failures: https://github.com/sigstore/sigstore-java/pull/1063, https://github.com/sigstore/sigstore-java/pull/1064, https://github.com/sigstore/sigstore-java/pull/1073, https://github.com/sigstore/sigstore-java/pull/1074, https://github.com/sigstore/sigstore-java/pull/1075

## Changed
- Remove oidc config from gradle plugin: https://github.com/sigstore/sigstore-java/pull/1076

# [2.0.0-rc1] - 2025-08-14

## Added
- Add support for rekor v2 logs https://github.com/sigstore/sigstore-java/pull/990, https://github.com/sigstore/sigstore-java/pull/1016, https://github.com/sigstore/sigstore-java/pull/1017, https://github.com/sigstore/sigstore-java/pull/1008, https://github.com/sigstore/sigstore-java/pull/1031, https://github.com/sigstore/sigstore-java/pull/1040
- Add support for timestamps https://github.com/sigstore/sigstore-java/pull/960, https://github.com/sigstore/sigstore-java/pull/975, https://github.com/sigstore/sigstore-java/pull/977, https://github.com/sigstore/sigstore-java/pull/978, https://github.com/sigstore/sigstore-java/pull/979
- Library support for token string auth https://github.com/sigstore/sigstore-java/pull/925
- ED25519 support in trusted\_root https://github.com/sigstore/sigstore-java/pull/983

## Fixed
- Fixed windows support https://github.com/sigstore/sigstore-java/pull/974
- Parsing json with unknown fields https://github.com/sigstore/sigstore-java/pull/966

## Changed
- Users can no longer specify signer object in KeylessSigner, use Algorithm Registry instead https://github.com/sigstore/sigstore-java/pull/1027 
- Users with custom sigstore infrastructure deployments must specify a SigningConfig to configure the KeylessSigner, individual urls for infrastructure pieces are removed https://github.com/sigstore/sigstore-java/pull/956, https://github.com/sigstore/sigstore-java/pull/965, https://github.com/sigstore/sigstore-java/pull/981

# [1.3.0] - 2025-02-25

## Added
- Add support for verifying dsse sigstore bundles https://github.com/sigstore/sigstore-java/pull/855

# [1.2.0] - 2024-12-4

## Added
- Add option to sigstore conformance cli to verify artifact digests in addition to file paths https://github.com/sigstore/sigstore-java/pull/859

## Security
- Ensure checkpoints for log inclusion proofs in sigstore bundles are correctly
  verified. https://github.com/sigstore/sigstore-java/commit/23fb4885e6704a5df4977f7acf253a745349edf9

# [1.1.0] - 2024-11-22

## Added
- Update sigstore tuf roots to v10 for staging and public-good https://github.com/sigstore/sigstore-java/pull/848
- Tuf conformance tests for tuf client spec conformance https://github.com/sigstore/sigstore-java/pull/838

## Changed
- Allow tuf updater to fetch meta without downloading targets https://github.com/sigstore/sigstore-java/pull/839
- Allow tuf targets and metadata to be stored and fetched separately https://github.com/sigstore/sigstore-java/pull/827

## Fixed
- Fix handling of tuf targets in subdirectories https://github.com/sigstore/sigstore-java/pull/853
- Fix tuf spec conformance for valid but duplicate signatures on a role https://github.com/sigstore/sigstore-java/pull/852
- Fix handling of rsa-pss and ed25519 signatures in tuf metadata https://github.com/sigstore/sigstore-java/pull/849/files

## Security
- Ensure log entries in sigstore bundles are entries that correspond to the 
  verification material (signature, artifact, public-key) provided to the 
  verifier. https://github.com/sigstore/sigstore-java/pull/856

# [1.0.0] - 2024-08-28

## Added
- `sigstore-java`, `sigstore-maven-plugin`, `dev.sigstore.sign` (gradle) are now GA
