/*
 * Copyright 2022 The Sigstore Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package dev.sigstore.tuf;

import static dev.sigstore.tuf.TestResources.UPDATER_SYNTHETIC_TRUSTED_ROOT;
import static dev.sigstore.tuf.json.TufGsonSupplier.TUF_GSON;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.google.common.base.Throwables;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.io.Resources;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import dev.sigstore.common.json.JsonParseException;
import dev.sigstore.http.URIFormat;
import dev.sigstore.tuf.encryption.Verifier;
import dev.sigstore.tuf.encryption.Verifiers;
import dev.sigstore.tuf.model.Hashes;
import dev.sigstore.tuf.model.ImmutableKey;
import dev.sigstore.tuf.model.ImmutableRootRole;
import dev.sigstore.tuf.model.ImmutableSignature;
import dev.sigstore.tuf.model.Key;
import dev.sigstore.tuf.model.Role;
import dev.sigstore.tuf.model.Root;
import dev.sigstore.tuf.model.RootRole;
import dev.sigstore.tuf.model.Signature;
import dev.sigstore.tuf.model.Snapshot;
import dev.sigstore.tuf.model.Targets;
import io.github.netmikey.logunit.api.LogCapturer;
import java.io.IOException;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okio.Buffer;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.event.Level;

class UpdaterTest {

  public static final String TEST_STATIC_UPDATE_TIME = "2022-09-09T13:37:00.00Z";

  static MockWebServer remote;
  static String remoteUrl;
  @TempDir Path localStorePath;
  @TempDir static Path localMirrorPath;

  @RegisterExtension
  LogCapturer logs = LogCapturer.create().captureForType(Updater.class, Level.DEBUG);

  @BeforeAll
  static void startRemoteResourceServer() throws IOException {
    remote = new MockWebServer();
    remote.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            try {
              String path = request.getPath().substring(1);
              Path file = localMirrorPath.resolve(path);
              if (Files.exists(file) && !Files.isDirectory(file)) {
                return new MockResponse()
                    .setResponseCode(200)
                    .setBody(new Buffer().write(Files.readAllBytes(file)));
              }
              return new MockResponse().setResponseCode(404);
            } catch (IOException e) {
              return new MockResponse().setResponseCode(500);
            }
          }
        });
    remote.start();
    remoteUrl = remote.url("/").toString();
  }

  @Test
  public void testRootUpdate_notEnoughSignatures() throws Exception {
    setupMirror("synthetic/root-unsigned", "2.root.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    try {
      updater.updateRoot();
      fail(
          "SignastureVerificationException was expected as 0 verification signatures should be present.");
    } catch (SignatureVerificationException e) {
      assertEquals(1, e.getRequiredSignatures(), "expected signature threshold");
      assertEquals(0, e.getVerifiedSignatures(), "expected verified signatures");
    }
  }

  @Test
  public void testRootUpdate_newRootHasUnknownFields() throws Exception {
    setupMirror("synthetic/root-update-with-unknown-fields", "4.root.json", "5.root.json");
    Path startingRoot =
        Path.of(
            Resources.getResource(
                    "dev/sigstore/tuf/synthetic/root-update-with-unknown-fields/4.root.json")
                .getPath());
    var updater = createTimeStaticUpdater(localStorePath, startingRoot);

    updater.updateRoot();
    Root root = TestResources.loadRoot(localStorePath.resolve("root.json"));
    assertEquals(5, root.getSignedMeta().getVersion());
  }

  @Test
  public void testRootUpdate_newRootHasEmptySignatures() throws Exception {
    setupMirror("synthetic/root-update-with-empty-signature", "2.root.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);

    updater.updateRoot();
    Root root = TestResources.loadRoot(localStorePath.resolve("root.json"));
    assertEquals(2, root.getSignedMeta().getVersion());
    logs.assertContains(
        "TUF: ignored unverifiable signature: '' for keyid: '0b5108e406f6d2f59ef767797b314be99d35903950ba43a2d51216eeeb8da98c'");
  }

  @Test
  public void testRootUpdate_newRootHasInvalidSignatures() throws Exception {
    setupMirror("synthetic/root-update-with-invalid-signature", "2.root.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);

    updater.updateRoot();
    Root root = TestResources.loadRoot(localStorePath.resolve("root.json"));
    assertEquals(2, root.getSignedMeta().getVersion());
    logs.assertContains(
        "TUF: ignored invalid signature: 'abcd123' for keyid: '0b5108e406f6d2f59ef767797b314be99d35903950ba43a2d51216eeeb8da98c', because 'exception decoding Hex string:");
  }

  @Test
  public void testRootUpdate_expiredRoot() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json");
    // root expires 2023-03-09T18:02:21Z
    var updater =
        createTimeStaticUpdater(
            localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT, "2023-05-13T14:35:59Z");
    try {
      updater.updateRoot();
      fail("The remote repo should be expired and cause a RoleExpiredException.");
    } catch (RoleExpiredException e) {
      assertEquals(ZonedDateTime.parse("2023-05-13T14:35:59Z"), e.getUpdateTime());
      // straight from remote-repo-expired/2.root.json
      assertEquals(ZonedDateTime.parse("2023-05-13T14:35:58Z"), e.getRoleExpirationTime());
    }
  }

  @Test
  public void testRootUpdate_wrongVersion() throws Exception {
    setupMirror("synthetic/root-wrong-version", "2.root.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    try {
      updater.updateRoot();
      fail("RoleVersionException expected fetching 2.root.json with a version field set to 3.");
    } catch (RollbackVersionException e) {
      assertEquals(2, e.getCurrentVersion(), "expected root version");
      assertEquals(1, e.getFoundVersion(), "found version");
    }
  }

  @Test
  public void testRootUpdate_metaFileTooBig() throws Exception {
    setupMirror("synthetic/root-too-big", "2.root.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    try {
      updater.updateRoot();
      fail("MetaFileExceedsMaxException expected as 2.root.json is larger than max allowable.");
    } catch (FileExceedsMaxLengthException e) {
      // expected
    }
  }

  @Test
  public void testTimestampUpdate_throwMetaNotFoundException() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    var ex = assertThrows(FileNotFoundException.class, updater::update);
    assertThat(ex.getMessage()).startsWith("file (timestamp.json) was not found at source");
  }

  @Test
  public void testTimestampUpdate_throwsSignatureVerificationException() throws Exception {
    setupMirror("synthetic/timestamp-unsigned", "2.root.json", "timestamp.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    var ex =
        assertThrows(
            SignatureVerificationException.class,
            updater::update,
            "The timestamp was not signed so should have thown a SignatureVerificationException.");
    assertEquals(0, ex.getVerifiedSignatures(), "verified signature threshold did not match");
    assertEquals(1, ex.getRequiredSignatures(), "required signatures found did not match");
  }

  @Test
  public void testTimestampUpdate_throwsRollbackVersionException() throws Exception {
    bootstrapLocalStore(localStorePath, "synthetic/test-template", "root.json", "timestamp.json");
    setupMirror("synthetic/timestamp-rollback-version", "2.root.json", "timestamp.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    var ex =
        assertThrows(
            RollbackVersionException.class,
            updater::update,
            "The repo in this test provides an older signed timestamp version that should have caused a RoleVersionException.");
    assertEquals(3, ex.getCurrentVersion(), "expected timestamp version did not match");
    assertEquals(1, ex.getFoundVersion(), "found timestamp version did not match");
  }

  @Test
  public void testTimestampUpdate_throwsRoleExpiredException() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");
    // timestamp expires 2022-12-10T18:07:30Z
    var updater =
        createTimeStaticUpdater(
            localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT, "2023-02-13T15:37:49Z");

    assertThrows(
        RoleExpiredException.class,
        updater::update,
        "Expects a RoleExpiredException as the repo timestamp.json should be expired.");
  }

  @Test
  public void testTimestampUpdate_noPreviousTimestamp_success() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateRoot();
    updater.updateTimestamp();
    assertStoreContains("timestamp.json");
    assertEquals(
        3,
        updater.getMetaStore().getTimestamp().getSignedMeta().getVersion(),
        "timestamp version did not match expectations");
  }

  @Test
  public void testTimestampUpdate_updateExistingTimestamp_success() throws Exception {
    bootstrapLocalStore(
        localStorePath, "synthetic/test-template", "1.root.json", "1.timestamp.json");
    setupMirror("synthetic/test-template", "1.root.json", "2.root.json", "timestamp.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertEquals(
        1,
        updater.getMetaStore().getTimestamp().getSignedMeta().getVersion(),
        "timestamp version should start at 1 before the update.");
    updater.updateRoot();
    updater.updateTimestamp();
    assertStoreContains("timestamp.json");
    assertEquals(
        3,
        updater.getMetaStore().getTimestamp().getSignedMeta().getVersion(),
        "timestamp version did not match expectations.");
  }

  @Test
  public void testSnapshotUpdate_snapshotMetaMissing() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateRoot();
    updater.updateTimestamp();
    assertThrows(
        FileNotFoundException.class,
        updater::updateSnapshot,
        "Expected remote with no snapshot.json to throw FileNotFoundException.");
  }

  @Test
  public void testSnapshotUpdate_invalidHash() throws Exception {
    setupMirror(
        "synthetic/snapshot-invalid-hash", "2.root.json", "timestamp.json", "3.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        InvalidHashesException.class,
        updater::update,
        "snapshot.json edited and should fail hash test.");
  }

  @Test
  public void testSnapshotUpdate_timestampSnapshotVersionMismatch() throws Exception {
    setupMirror(
        "synthetic/snapshot-version-mismatch", "2.root.json", "timestamp.json", "3.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        SnapshotVersionMismatchException.class,
        updater::update,
        "snapshot version should not match the timestamp metadata.");
  }

  @Test
  public void testSnapshotUpdate_snapshotTargetMissing() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "1.timestamp.json",
        "1.snapshot.json");
    setupMirror(
        "synthetic/snapshot-target-missing", "2.root.json", "timestamp.json", "4.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        SnapshotTargetMissingException.class,
        updater::update,
        "All targets from previous versions of snapshot should be contained in future versions of snapshot.");
  }

  @Test
  public void testSnapshotUpdate_snapshotTargetVersionRollback() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "2.timestamp.json",
        "2.snapshot.json");
    setupMirror(
        "synthetic/snapshot-target-version-rollback",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        SnapshotTargetVersionException.class,
        updater::update,
        "The new snapshot.json has a targets.json version that is lower than the current target and so we expect a SnapshotTargetVersionException.");
  }

  @Test
  public void testSnapshotUpdate_success() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateRoot();
    updater.updateTimestamp();
    updater.updateSnapshot();
  }

  @Test
  public void testSnapshotUpdate_expired() throws Exception {
    setupMirror("synthetic/snapshot-expired", "2.root.json", "timestamp.json", "3.snapshot.json");
    // snapshot expires 2022-11-19T18:07:27Z
    var updater =
        createTimeStaticUpdater(
            localStorePath,
            UPDATER_SYNTHETIC_TRUSTED_ROOT,
            "2022-11-20T18:07:27Z"); // one day after
    assertThrows(
        RoleExpiredException.class,
        updater::update,
        "Expects a RoleExpiredException as the repo snapshot.json should be expired.");
  }

  @Test
  public void testTargetsUpdate_targetMetaMissing() throws Exception {
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        FileNotFoundException.class,
        updater::update,
        "Expected remote with no target.json to throw FileNotFoundException.");
  }

  @Test
  public void testTargetsUpdate_invalidHash() throws Exception {
    setupMirror(
        "synthetic/targets-invalid-hash",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        InvalidHashesException.class,
        updater::update,
        "targets.json has been modified to have an invalid hash.");
  }

  @Test
  public void testTargetsUpdate_snapshotVersionMismatch() throws Exception {
    setupMirror(
        "synthetic/targets-snapshot-version-mismatch",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(
        SnapshotVersionMismatchException.class,
        updater::update,
        "targets version should not match the snapshot targets metadata.");
  }

  @Test
  public void testTargetsUpdate_targetExpired() throws Exception {
    // targets expires 2022-11-19T18:07:27Z
    setupMirror(
        "synthetic/targets-expired",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    var updater =
        createTimeStaticUpdater(
            localStorePath,
            UPDATER_SYNTHETIC_TRUSTED_ROOT,
            "2022-11-20T18:07:27Z"); // one day after
    assertThrows(
        RoleExpiredException.class,
        updater::update,
        "targets are out of date and should cause RoleExpiredException.");
  }

  @Test
  public void testTargetsUpdate_success() throws Exception {
    setupMirror(
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    var updater =
        createTimeStaticUpdater(
            localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT, "2022-11-20T18:07:27Z");
    updater.updateMeta();
    var localTargets = updater.getMetaStore().getTargets();
    assertNotNull(localTargets);
    var remoteTargets =
        TUF_GSON
            .get()
            .fromJson(
                Files.newBufferedReader(localMirrorPath.resolve("3.targets.json")), Targets.class);
    assertEquals(localTargets.getSignedMeta(), remoteTargets.getSignedMeta());
  }

  @Test
  public void testUpdateMeta_partialFailureOnTargets_retriesAndUpdatesTargets() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "1.timestamp.json",
        "1.snapshot.json",
        "1.targets.json");
    // Mirror has timestamp v3 and snapshot v3 (pointing to targets v3), but 3.targets.json is
    // initially missing.
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);

    assertThrows(FileNotFoundException.class, updater::updateMeta);
    assertEquals(3, updater.getMetaStore().getTimestamp().getSignedMeta().getVersion());
    assertEquals(3, updater.getMetaStore().getSnapshot().getSignedMeta().getVersion());
    assertEquals(1, updater.getMetaStore().getTargets().getSignedMeta().getVersion());

    // Subsequent updateMeta() with same timestamp v3 must not silently accept stale targets v1.
    assertThrows(FileNotFoundException.class, updater::updateMeta);

    // Once 3.targets.json becomes available, updateMeta() must fetch and persist it.
    setupMirror("synthetic/test-template", "3.targets.json");
    updater.updateMeta();
    assertEquals(3, updater.getMetaStore().getTargets().getSignedMeta().getVersion());
  }

  @Test
  public void testUpdateMeta_partialFailureOnSnapshot_retriesAndUpdatesSnapshotAndTargets()
      throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "1.timestamp.json",
        "1.snapshot.json",
        "1.targets.json");
    // Mirror has timestamp v3 (pointing to snapshot v3), but 3.snapshot.json is initially missing.
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);

    assertThrows(FileNotFoundException.class, updater::updateMeta);
    assertEquals(3, updater.getMetaStore().getTimestamp().getSignedMeta().getVersion());
    assertEquals(1, updater.getMetaStore().getSnapshot().getSignedMeta().getVersion());
    assertEquals(1, updater.getMetaStore().getTargets().getSignedMeta().getVersion());

    // Subsequent updateMeta() with same timestamp v3 must not silently accept stale snapshot v1.
    assertThrows(FileNotFoundException.class, updater::updateMeta);

    // Once snapshot v3 and targets v3 become available, updateMeta() must fetch and persist both.
    setupMirror("synthetic/test-template", "3.snapshot.json", "3.targets.json");
    updater.updateMeta();
    assertEquals(3, updater.getMetaStore().getSnapshot().getSignedMeta().getVersion());
    assertEquals(3, updater.getMetaStore().getTargets().getSignedMeta().getVersion());
  }

  @Test
  public void testUpdateMeta_equalVersionTimestampExpired_throwsRoleExpiredException()
      throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");
    // timestamp expires 2023-02-13T15:37:48Z; root expires 2023-05-13T14:35:58Z
    var updater =
        createTimeStaticUpdater(
            localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT, "2023-02-14T00:00:00Z");

    var ex =
        assertThrows(
            RoleExpiredException.class,
            updater::updateMeta,
            "Replaying an expired equal-version timestamp should throw RoleExpiredException.");
    assertEquals(ZonedDateTime.parse("2023-02-14T00:00:00Z"), ex.getUpdateTime());
    assertEquals(ZonedDateTime.parse("2023-02-13T15:37:48Z"), ex.getRoleExpirationTime());
  }

  @Test
  public void testUpdateMeta_equalVersionTimestamp_expiredLocalSnapshot_throwsRoleExpiredException()
      throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/snapshot-expired",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json");
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY
            .resolve("synthetic/test-template")
            .resolve("3.targets.json"),
        localStorePath.resolve("targets.json"));
    setupMirror("synthetic/snapshot-expired", "2.root.json", "timestamp.json");
    // snapshot expires 2022-11-19T18:07:27Z; timestamp expires 2023-02-13T15:37:48Z
    var updater =
        createTimeStaticUpdater(
            localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT, "2022-11-20T18:07:27Z");

    var ex =
        assertThrows(
            RoleExpiredException.class,
            updater::updateMeta,
            "Reusing an expired local snapshot should throw RoleExpiredException.");
    assertEquals(ZonedDateTime.parse("2022-11-20T18:07:27Z"), ex.getUpdateTime());
    assertEquals(ZonedDateTime.parse("2022-11-19T18:07:27Z"), ex.getRoleExpirationTime());
  }

  @Test
  public void testUpdateMeta_equalVersionTimestamp_expiredLocalTargets_throwsRoleExpiredException()
      throws Exception {
    setupMirror(
        "synthetic/targets-expired",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    // Initial update succeeds before targets expires (2022-11-19T18:07:27Z).
    var initialUpdater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    initialUpdater.updateMeta();

    // Remove 3.targets.json from mirror to ensure the failure comes from the cached-targets path.
    Files.delete(localMirrorPath.resolve("3.targets.json"));

    // After targets expires (while root, timestamp, and snapshot remain valid), updateMeta fails.
    var laterUpdater =
        createTimeStaticUpdater(
            localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT, "2022-11-20T18:07:27Z");
    var ex =
        assertThrows(
            RoleExpiredException.class,
            laterUpdater::updateMeta,
            "Reusing expired local targets should throw RoleExpiredException.");
    assertEquals(ZonedDateTime.parse("2022-11-20T18:07:27Z"), ex.getUpdateTime());
    assertEquals(ZonedDateTime.parse("2022-11-19T18:07:27Z"), ex.getRoleExpirationTime());
  }

  @Test
  public void testUpdateMeta_snapshotMissingTargetsEntry_throwsSnapshotTargetMissingException()
      throws Exception {
    setupMirror(
        "synthetic/snapshot-target-missing", "2.root.json", "timestamp.json", "4.snapshot.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);

    var ex = assertThrows(SnapshotTargetMissingException.class, updater::updateMeta);
    assertThat(ex.getMessage()).contains("targets.json");
  }

  @Test
  public void testUpdateMeta_invalidLocalTimestampSignature_replacesFromRemote() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "3.snapshot.json",
        "3.targets.json");
    // timestamp-unsigned/timestamp.json has version 3 (expires 2022-12-10) with no signatures.
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve(
            "synthetic/timestamp-unsigned/timestamp.json"),
        localStorePath.resolve("timestamp.json"));
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    // Verify the unsigned local timestamp was replaced by the signed remote copy (expires
    // 2023-02-13).
    assertEquals(
        ZonedDateTime.parse("2023-02-13T15:37:48Z"),
        updater.getMetaStore().getTimestamp().getSignedMeta().getExpiresAsDate());
    assertEquals(1, updater.getMetaStore().getTimestamp().getSignatures().size());
    assertThat(logs.getEvents())
        .anyMatch(
            e ->
                e.getLevel() == Level.DEBUG
                    && e.getMessage()
                        .contains(
                            "TUF: Cached timestamp failed verification, ignoring local copy:"));
  }

  @Test
  public void testUpdateMeta_invalidLocalTargetsSignature_refetchesFromRemote() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json");
    // targets-invalid-hash/3.targets.json has a modified expires (2024 vs 2023), invalidating its
    // signature against 2.root.json.
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve(
            "synthetic/targets-invalid-hash/3.targets.json"),
        localStorePath.resolve("targets.json"));
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.targets.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertEquals(
        ZonedDateTime.parse("2023-05-12T14:37:48Z"),
        updater.getMetaStore().getTargets().getSignedMeta().getExpiresAsDate());

    // Remove 3.targets.json from mirror and verify the restored local copy is now reused.
    Files.delete(localMirrorPath.resolve("3.targets.json"));
    createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT).updateMeta();
  }

  @Test
  public void testUpdateMeta_invalidLocalSnapshotSignature_refetchesFromRemote() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.targets.json");
    // snapshot-invalid-hash/3.snapshot.json has a modified expires (2025 vs 2023), invalidating its
    // signature against 2.root.json.
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve(
            "synthetic/snapshot-invalid-hash/3.snapshot.json"),
        localStorePath.resolve("snapshot.json"));
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.snapshot.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertEquals(
        ZonedDateTime.parse("2023-02-19T15:37:48Z"),
        updater.getMetaStore().getSnapshot().getSignedMeta().getExpiresAsDate());

    // Remove 3.snapshot.json from mirror and verify the restored local copy is now reused.
    Files.delete(localMirrorPath.resolve("3.snapshot.json"));
    createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT).updateMeta();
  }

  @Test
  public void testUpdateMeta_corruptLocalSnapshotWithHigherTargetVersion_recoversFromRemote()
      throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    // Tamper with cached snapshot's targets.json version (invalidating its signature). Step 5
    // rollback checks must ignore an unverified local snapshot so recovery from remote succeeds.
    Path localSnapshotFile = localStorePath.resolve("snapshot.json");
    String original = Files.readString(localSnapshotFile);
    String tampered = original.replace("\"version\":3}}", "\"version\":99}}");
    assertNotEquals(original, tampered);
    Files.writeString(localSnapshotFile, tampered);
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.snapshot.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertEquals(
        3,
        updater
            .getMetaStore()
            .getSnapshot()
            .getSignedMeta()
            .getTargetMeta("targets.json")
            .getVersion());
  }

  @Test
  public void testUpdateMeta_invalidTargetsSignatureOnBothLocalAndRemote_throwsSignatureError()
      throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/no-size-no-hash-snapshot-timestamp",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json");
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve(
            "synthetic/targets-invalid-hash/3.targets.json"),
        localStorePath.resolve("targets.json"));
    setupMirror("synthetic/no-size-no-hash-snapshot-timestamp", "2.root.json", "timestamp.json");
    setupMirror("synthetic/targets-invalid-hash", "3.targets.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(SignatureVerificationException.class, updater::updateMeta);
  }

  @Test
  public void testUpdateMeta_invalidSnapshotSignatureOnBothLocalAndRemote_throwsSignatureError()
      throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/no-size-no-hash-snapshot-timestamp",
        "2.root.json",
        "timestamp.json");
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve(
            "synthetic/snapshot-invalid-hash/3.snapshot.json"),
        localStorePath.resolve("snapshot.json"));
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve("synthetic/test-template/3.targets.json"),
        localStorePath.resolve("targets.json"));
    setupMirror("synthetic/no-size-no-hash-snapshot-timestamp", "2.root.json", "timestamp.json");
    setupMirror("synthetic/snapshot-invalid-hash", "3.snapshot.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(SignatureVerificationException.class, updater::updateMeta);
  }

  @Test
  public void testRootUpdate_keyRotationClearsTimestampSnapshotAndTargets() throws Exception {
    // 4.root.json -> 5.root.json rotates timestamp, snapshot, and targets keys.
    setupMirror("synthetic/root-update-with-unknown-fields", "4.root.json", "5.root.json");
    Path startingRoot =
        Path.of(
            Resources.getResource(
                    "dev/sigstore/tuf/synthetic/root-update-with-unknown-fields/4.root.json")
                .getPath());
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    Files.copy(
        startingRoot, localStorePath.resolve("root.json"), StandardCopyOption.REPLACE_EXISTING);

    var updater = createTimeStaticUpdater(localStorePath, startingRoot);
    updater.updateRoot();

    var metaStore = updater.getMetaStore();
    assertEquals(5, metaStore.getRoot().getSignedMeta().getVersion());
    assertTrue(metaStore.findTimestamp().isEmpty());
    assertTrue(metaStore.findSnapshot().isEmpty());
    assertTrue(metaStore.findTargets().isEmpty());
  }

  @ParameterizedTest
  @CsvSource({
    "timestamp, '{\"signed\":', timestamp.json",
    "timestamp, '', timestamp.json",
    "timestamp, '{\"signed\":{\"_type\":\"snapshot\",\"spec_version\":\"1.0\",\"version\":3,\"expires\":\"2023-02-19T15:37:48Z\",\"meta\":{}},\"signatures\":[]}', timestamp.json",
    "snapshot, '{\"signed\":', 3.snapshot.json",
    "snapshot, '', 3.snapshot.json",
    "targets, '{\"signed\":', 3.targets.json",
    "targets, '', 3.targets.json",
  })
  public void testUpdateMeta_corruptLocalNonRootMeta_recoversFromRemote(
      String role, String corruptContent, String remoteFile) throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    Files.writeString(localStorePath.resolve(role + ".json"), corruptContent);
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");
    if (!"timestamp.json".equals(remoteFile)) {
      setupMirror("synthetic/test-template", remoteFile);
    }

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertThat(logs.getEvents())
        .anyMatch(
            e ->
                e.getLevel() == Level.DEBUG
                    && e.getMessage()
                        .contains(
                            "TUF: Cached " + role + " failed to parse, ignoring local copy:"));

    // Verify the repaired local file is readable by a fresh updater.
    var fresh = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertEquals(3, fresh.getMetaStore().getTimestamp().getSignedMeta().getVersion());
    assertEquals(3, fresh.getMetaStore().getSnapshot().getSignedMeta().getVersion());
    assertEquals(3, fresh.getMetaStore().getTargets().getSignedMeta().getVersion());
  }

  @Test
  public void testUpdateMeta_staleTargetsWithOldKey_replacesWithoutVerifying() throws Exception {
    bootstrapLocalStore(
        localStorePath,
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "1.targets.json");
    // Simulate a cached older targets version signed by a rotated-out targets key.
    Path localTargets = localStorePath.resolve("targets.json");
    Files.writeString(
        localTargets, Files.readString(localTargets).replace("\"sig\":\"", "\"sig\":\"00"));
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json", "3.targets.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertEquals(3, updater.getMetaStore().getTargets().getSignedMeta().getVersion());
    assertThat(logs.getEvents()).noneMatch(e -> e.getMessage().contains("ignoring local copy"));
  }

  @Test
  public void testUpdateMeta_corruptLocalRoot_failsClosed() throws Exception {
    bootstrapLocalStore(localStorePath, "synthetic/test-template", "2.root.json");
    Files.writeString(localStorePath.resolve("root.json"), "{\"signed\":");
    setupMirror("synthetic/test-template", "2.root.json", "timestamp.json");

    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    assertThrows(JsonParseException.class, updater::updateMeta);
  }

  @Test
  public void testTargetsDownload_targetMissingTargetMetadata() throws Exception {
    setupMirror(
        "synthetic/targets-download-missing-target-metadata",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    var ex =
        assertThrows(
            JsonParseException.class,
            updater::update,
            "targets.json data should be causing a gson error due to missing TargetData. If at some point we support nullable TargetData this test should be updated to expect TargetMetadataMissingException while calling downloadTargets().");
    assertThat(ex.getMessage())
        .endsWith(
            "Cannot build TargetData, some of required attributes are not set [hashes, length]");
  }

  @Test
  public void testTargetsDownload_targetFileNotFound() throws Exception {
    setupMirror(
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertThrows(
        FileNotFoundException.class,
        () -> updater.downloadTargets(updater.getMetaStore().getTargets()),
        "the target file for download should be missing from the repo and cause an exception.");
  }

  @Test
  public void testTargetsDownload_targetInvalidLength() throws Exception {
    setupMirror(
        "synthetic/targets-download-invalid-length",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json",
        "targets/860de8f9a858eea7190fcfa1b53fe55914d3c38f17f8f542273012d19cc9509bb423f37b7c13c577a56339ad7f45273b479b1d0df837cb6e20a550c27cce0885.test.txt");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertThrows(
        FileExceedsMaxLengthException.class,
        () -> updater.downloadTargets(updater.getMetaStore().getTargets()),
        "The target file is expected to not match the length specified in targets.json target data.");
  }

  @Test
  public void testTargetsDownload_targetFileInvalidHash() throws Exception {
    setupMirror(
        "synthetic/targets-download-invalid-hash",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json",
        "targets/860de8f9a858eea7190fcfa1b53fe55914d3c38f17f8f542273012d19cc9509bb423f37b7c13c577a56339ad7f45273b479b1d0df837cb6e20a550c27cce0885.test.txt");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    assertThrows(
        InvalidHashesException.class,
        () -> updater.downloadTargets(updater.getMetaStore().getTargets()),
        "The target file has been modified and should not match the expected hash");
  }

  @Test
  public void testTargetsDownload_success() throws Exception {
    setupMirror(
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json",
        "targets/860de8f9a858eea7190fcfa1b53fe55914d3c38f17f8f542273012d19cc9509bb423f37b7c13c577a56339ad7f45273b479b1d0df837cb6e20a550c27cce0885.test.txt",
        "targets/32005f02eac21b4cf161a02495330b6c14b548622b5f7e19d59ecfa622de650603ecceea39ed86cc322749a813503a72ad14ce5462c822b511eaf2f2cd2ad8f2.test.txt.v2",
        "targets/53904bc6216230bf8da0ec42d34004a3f36764de698638641870e37d270e4fd13e1079285f8bca73c2857a279f6f7fbc82038274c3eb48ec5bb2da9b2e30491a.test2.txt");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.update();
    assertNotNull(updater.getTargetStore().readTarget("test.txt"));
    assertNotNull(updater.getTargetStore().readTarget("test.txt.v2"));
    assertNotNull(updater.getTargetStore().readTarget("test2.txt"));
  }

  // Ensure we accept sha256 or sha512 on hashes for targets
  @Test
  public void testTargetsDownload_sha256Only() throws Exception {
    setupMirror(
        "synthetic/targets-sha256-or-sha512",
        "1.root.json",
        "2.root.json",
        "2.snapshot.json",
        "1.targets.json",
        "timestamp.json",
        "targets/2dff935df7d1e1221ef52c753091c487c6fdaabbb0b0e2b193764de8cd7c1222776c61d7ef21f20a4d031a6a6bfa631713df7c4f71b4ee21d362152d4618d514.test2.txt",
        "targets/55f8718109829bf506b09d8af615b9f107a266e19f7a311039d1035f180b22d4.test.txt");
    var UPDATER_ROOT =
        Path.of(
            Resources.getResource("dev/sigstore/tuf/synthetic/targets-sha256-or-sha512/root.json")
                .getPath());
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_ROOT);
    assertDoesNotThrow(updater::update);
  }

  @Test
  public void testDownloadTarget_singleTarget() throws Exception {
    setupMirror(
        "synthetic/test-template",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json",
        "targets/860de8f9a858eea7190fcfa1b53fe55914d3c38f17f8f542273012d19cc9509bb423f37b7c13c577a56339ad7f45273b479b1d0df837cb6e20a550c27cce0885.test.txt",
        "targets/32005f02eac21b4cf161a02495330b6c14b548622b5f7e19d59ecfa622de650603ecceea39ed86cc322749a813503a72ad14ce5462c822b511eaf2f2cd2ad8f2.test.txt.v2",
        "targets/53904bc6216230bf8da0ec42d34004a3f36764de698638641870e37d270e4fd13e1079285f8bca73c2857a279f6f7fbc82038274c3eb48ec5bb2da9b2e30491a.test2.txt");
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    updater.updateMeta();
    updater.downloadTarget("test.txt");
    Assertions.assertEquals(1, countFilesInTargetsDir(updater));
    updater.downloadTarget("test2.txt");
    Assertions.assertEquals(2, countFilesInTargetsDir(updater));
  }

  @Test
  public void testDownloadTarget_inSubDirectory() throws Exception {
    var root =
        Path.of(
            Resources.getResource("dev/sigstore/tuf/synthetic/targets-with-subdirs/root.json")
                .getPath());
    setupMirror(
        "synthetic/targets-with-subdirs",
        "1.root.json",
        "timestamp.json",
        "1.snapshot.json",
        "1.targets.json",
        "targets/subdir/860de8f9a858eea7190fcfa1b53fe55914d3c38f17f8f542273012d19cc9509bb423f37b7c13c577a56339ad7f45273b479b1d0df837cb6e20a550c27cce0885.test.txt");
    var updater = createTimeStaticUpdater(localStorePath, root);
    updater.updateMeta();
    updater.downloadTarget("subdir/test.txt");
    Assertions.assertEquals(1, countFilesInTargetsDir(updater));
  }

  private long countFilesInTargetsDir(Updater updater) throws IOException {
    try (var filesStream =
        Files.list(((FileSystemTufStore) updater.getTargetStore()).getTargetsDir())) {
      return filesStream.count();
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }

  private static final byte[] TEST_HASH_VERIFYIER_BYTES =
      "testdata".getBytes(StandardCharsets.UTF_8);
  private static final String GOOD_256_HASH =
      "810ff2fb242a5dee4220f2cb0e6a519891fb67f2f828a6cab4ef8894633b1f50";
  private static final String GOOD_512_HASH =
      "76f4ca48f5eea90471fc0579e2fb21078e06641a7233395825550e5629efca7f06dd30bcd387ddf2fbc114beeab3f0dd995eb5743751bd7273d0e514ecb3939b";

  private static final String BAD_HASH = "bad";

  private static class TestHashes implements Hashes {

    private final String sha256;
    private final String sha512;

    private TestHashes(String sha256, String sha512) {
      this.sha256 = sha256;
      this.sha512 = sha512;
    }

    @Override
    public String getSha256() {
      return sha256;
    }

    @Override
    public String getSha512() {
      return sha512;
    }
  }

  @Test
  public void testVerifyHashes_noHashes() {
    assertThrows(
        IllegalArgumentException.class,
        () -> Updater.verifyHashes("test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(null, null)),
        "If no hashes are provided it should cause an error.");
  }

  @Test
  public void testVerifyHashes_bad256Null512() {
    assertThrows(
        InvalidHashesException.class,
        () ->
            Updater.verifyHashes("test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(BAD_HASH, null)),
        "If the hash doesn't match we expect an error.");
  }

  @Test
  public void testVerifyHashes_bad512Null256() {
    assertThrows(
        InvalidHashesException.class,
        () ->
            Updater.verifyHashes("test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(null, BAD_HASH)),
        "If the hash doesn't match we expect an error.");
  }

  @Test
  public void testVerifyHashes_badBoth() {
    assertThrows(
        InvalidHashesException.class,
        () ->
            Updater.verifyHashes(
                "test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(BAD_HASH, BAD_HASH)),
        "If both hashes don't match we still expect an error.");
  }

  @Test
  public void testVerifyHashes_good256Null512() {
    // We don't expect an exception since we'e provided a valid hash 256 value.
    Updater.verifyHashes("test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(GOOD_256_HASH, null));
  }

  @Test
  public void testVerifyHashes_good512Null256() {
    // We don't expect an exception since we'e provided a valid hash 512 value.
    Updater.verifyHashes("test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(null, GOOD_512_HASH));
  }

  @Test
  public void testVerifyHashes_goodBoth() {
    // We don't expect an exception since we'e provided a valid hash 512 value.
    Updater.verifyHashes(
        "test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(GOOD_256_HASH, GOOD_512_HASH));
  }

  @Test
  public void testVerifyHashes_good256Bad512() {
    assertThrows(
        InvalidHashesException.class,
        () ->
            Updater.verifyHashes(
                "test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(GOOD_256_HASH, BAD_HASH)),
        "If one of the hashes is invalid we still produce an error.");
  }

  @Test
  public void testVerifyHashes_good512Bad256() {
    assertThrows(
        InvalidHashesException.class,
        () ->
            Updater.verifyHashes(
                "test", TEST_HASH_VERIFYIER_BYTES, new TestHashes(BAD_HASH, GOOD_512_HASH)),
        "If one of the hashes is invalid we still expect an error.");
  }

  private void bootstrapLocalStore(
      Path localStore, String tufFolder, String rootFile, String... roleFiles) throws IOException {
    Files.copy(
        TestResources.TUF_TEST_DATA_DIRECTORY.resolve(tufFolder).resolve(rootFile),
        localStore.resolve("root.json"));
    for (String file : roleFiles) {
      // strip version from versioned filenames (e.g. 1.timestamp.json)
      String destinationFilename =
          file.matches("^\\d.*") ? file.substring(file.indexOf('.') + 1) : file;
      Files.copy(
          TestResources.TUF_TEST_DATA_DIRECTORY.resolve(tufFolder).resolve(file),
          localStore.resolve(destinationFilename));
    }
  }

  // sigs and keys with the same number have the same key ids.
  static final Signature SIG_1 =
      ImmutableSignature.builder()
          .keyId("2f64fb5eac0cf94dd39bb45308b98920055e9a0d8e012a7220787834c60aef97")
          .signature(
              "3046022100f7d4abde3d694fba01af172466629249a6743efd04c3999f958494842a7aee1f022100d19a295f9225247f17650fdb4ad50b99c2326700aadd0afaec4ae418941c7c59")
          .build();
  static final Signature SIG_2 =
      ImmutableSignature.builder()
          .keyId("eaf22372f417dd618a46f6c627dbc276e9fd30a004fc94f9be946e73f8bd090b")
          .signature(
              "3045022075ec28360b3e310db9d3de281a5286e37884aefd9f0b7193ad67c68ab6ee95a2022100aa08a93c58d74d9cb128cea765cae378efe86092f253b75fd427aede48ac7e22")
          .build();
  static final Map.Entry<String, Key> PUB_KEY_1 =
      Map.entry(
          "2f64fb5eac0cf94dd39bb45308b98920055e9a0d8e012a7220787834c60aef97",
          newKey(
              "04cbc5cab2684160323c25cd06c3307178a6b1d1c9b949328453ae473c5ba7527e35b13f298b41633382241f3fd8526c262d43b45adee5c618fa0642c82b8a9803"));
  static final Map.Entry<String, Key> PUB_KEY_2 =
      Map.entry(
          "eaf22372f417dd618a46f6c627dbc276e9fd30a004fc94f9be946e73f8bd090b",
          newKey(
              "04117b33dd265715bf23315e368faa499728db8d1f0a377070a1c7b1aba2cc21be6ab1628e42f2cdd7a35479f2dce07b303a8ba646c55569a8d2a504ba7e86e447"));
  static final Map.Entry<String, Key> PUB_KEY_3 =
      Map.entry(
          "f40f32044071a9365505da3d1e3be6561f6f22d0e60cf51df783999f6c3429cb",
          newKey(
              "04cc1cd53a61c23e88cc54b488dfae168a257c34fac3e88811c55962b24cffbfecb724447999c54670e365883716302e49da57c79a33cd3e16f81fbc66f0bcdf48"));

  @Test
  public void testVerifyDelegate_verified() throws Exception {
    List<Signature> sigs = ImmutableList.of(SIG_1, SIG_2);

    Map<String, Key> publicKeys =
        ImmutableMap.of(
            PUB_KEY_1.getKey(), PUB_KEY_1.getValue(),
            PUB_KEY_2.getKey(), PUB_KEY_2.getValue());
    Role delegate =
        ImmutableRootRole.builder()
            .addKeyids(PUB_KEY_1.getKey(), PUB_KEY_2.getKey())
            .threshold(2)
            .build();
    byte[] verificationMaterial = "alksdjfas".getBytes(StandardCharsets.UTF_8);

    createAlwaysVerifyingUpdater().verifyDelegate(sigs, publicKeys, delegate, verificationMaterial);
    // we are good
  }

  @Test
  public void testVerifyDelegate_verificationFailed() throws Exception {
    List<Signature> sigs = ImmutableList.of(SIG_1, SIG_2);

    Map<String, Key> publicKeys = ImmutableMap.of(PUB_KEY_1.getKey(), PUB_KEY_1.getValue());
    Role delegate = ImmutableRootRole.builder().addKeyids(PUB_KEY_1.getKey()).threshold(1).build();
    byte[] verificationMaterial = "alksdjfas".getBytes(StandardCharsets.UTF_8);
    var updater = Updater.builder().setVerifiers(ALWAYS_FAILS).build();
    try {
      updater.verifyDelegate(sigs, publicKeys, delegate, verificationMaterial);
      fail("This should have failed since the public key for PUB_KEY_1 should fail to verify.");
    } catch (SignatureVerificationException e) {
      assertEquals(
          1, e.getRequiredSignatures(), "required signature count did not match expectations.");
      assertEquals(0, e.getVerifiedSignatures(), "verified signature expectations did not match.");
    }
  }

  @Test
  public void testVerifyDelegate_belowThreshold() throws Exception {
    List<Signature> sigs = ImmutableList.of(SIG_1, SIG_2);

    Map<String, Key> publicKeys = ImmutableMap.of(PUB_KEY_1.getKey(), PUB_KEY_1.getValue());
    Role delegate =
        ImmutableRootRole.builder()
            .addKeyids(PUB_KEY_1.getKey(), PUB_KEY_2.getKey())
            .threshold(2)
            .build();
    byte[] verificationMaterial = "alksdjfas".getBytes(StandardCharsets.UTF_8);

    try {
      createAlwaysVerifyingUpdater()
          .verifyDelegate(sigs, publicKeys, delegate, verificationMaterial);
      fail(
          "Test should have thrown SignatureVerificationException due to insufficient public keys");
    } catch (SignatureVerificationException e) {
      assertEquals(1, e.getVerifiedSignatures(), "verified signature expectations did not match.");
      assertEquals(
          2, e.getRequiredSignatures(), "required signature count did not match expectations.");
    }
  }

  // Just testing boundary conditions for iteration bugs.
  @Test
  public void testVerifyDelegate_emptyLists() throws Exception {
    List<Signature> sigs = ImmutableList.of();

    Map<String, Key> publicKeys = ImmutableMap.of();
    Role delegate = ImmutableRootRole.builder().addKeyids().threshold(2).build();
    byte[] verificationMaterial = "alksdjfas".getBytes(StandardCharsets.UTF_8);

    try {
      createAlwaysVerifyingUpdater()
          .verifyDelegate(sigs, publicKeys, delegate, verificationMaterial);
      fail(
          "Test should have thrown SignatureVerificationException due to insufficient public keys");
    } catch (SignatureVerificationException e) {
      assertEquals(0, e.getVerifiedSignatures(), "verified signature expectations did not match.");
      assertEquals(
          2, e.getRequiredSignatures(), "required signature count did not match expectations.");
    }
  }

  @Test
  public void testVerifyDelegate_goodSigsAndKeysButNotInRole() throws Exception {
    List<Signature> sigs = ImmutableList.of(SIG_1, SIG_2);

    Map<String, Key> publicKeys =
        ImmutableMap.of(
            PUB_KEY_1.getKey(), PUB_KEY_1.getValue(),
            PUB_KEY_2.getKey(), PUB_KEY_2.getValue());
    Role delegate =
        ImmutableRootRole.builder()
            .addKeyids(PUB_KEY_1.getKey(), PUB_KEY_3.getKey())
            .threshold(2)
            .build();
    byte[] verificationMaterial = "alksdjfas".getBytes(StandardCharsets.UTF_8);

    try {
      createAlwaysVerifyingUpdater()
          .verifyDelegate(sigs, publicKeys, delegate, verificationMaterial);
      fail(
          "Test should have thrown SignatureVerificationException due to insufficient public keys");
    } catch (SignatureVerificationException e) {
      // pub key #1 and #3 were allowed, but only #1 and #2 were present so verification only
      // verified #1.
      assertEquals(1, e.getVerifiedSignatures(), "verified signature expectations did not match.");
      assertEquals(
          2, e.getRequiredSignatures(), "required signature count did not match expectations.");
    }
  }

  @Test
  public void testVerifyDelegate_explicitRoleMismatchAndMissingRole_throwsTufException()
      throws Exception {
    Path templateDir = TestResources.TUF_TEST_DATA_DIRECTORY.resolve("synthetic/test-template");
    Root root = TestResources.loadRoot(templateDir.resolve("2.root.json"));
    Snapshot snapshot =
        TUF_GSON
            .get()
            .fromJson(Files.readString(templateDir.resolve("3.snapshot.json")), Snapshot.class);
    Targets targets =
        TUF_GSON
            .get()
            .fromJson(Files.readString(templateDir.resolve("3.targets.json")), Targets.class);
    var updater = createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);

    assertDoesNotThrow(() -> updater.verifyDelegate(root, RootRole.SNAPSHOT, snapshot));

    TufException mismatchEx =
        assertThrows(
            TufException.class, () -> updater.verifyDelegate(root, RootRole.TARGETS, snapshot));
    assertThat(mismatchEx.getMessage()).contains("Metadata type mismatch");

    JsonObject rootJson =
        JsonParser.parseString(Files.readString(templateDir.resolve("2.root.json")))
            .getAsJsonObject();
    rootJson.getAsJsonObject("signed").getAsJsonObject("roles").remove(RootRole.TARGETS);
    Root rootWithoutTargets = TUF_GSON.get().fromJson(rootJson, Root.class);

    TufException missingRoleEx =
        assertThrows(
            TufException.class,
            () -> updater.verifyDelegate(rootWithoutTargets, RootRole.TARGETS, targets));
    assertThat(missingRoleEx.getMessage()).contains("Role 'targets' is missing");
  }

  @Test
  public void testUpdate_snapshotsAndTimestampHaveNoSizeAndNoHashesInMeta() throws Exception {
    setupMirror(
        "synthetic/no-size-no-hash-snapshot-timestamp",
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json");
    var updater =
        createTimeStaticUpdater(
            localStorePath,
            UPDATER_SYNTHETIC_TRUSTED_ROOT,
            "2022-11-20T18:07:27Z"); // one day after
    updater.updateRoot();
    updater.updateTimestamp();
    updater.updateSnapshot();

    var timestamp = updater.getMetaStore().getTimestamp();
    var snapshot = updater.getMetaStore().getSnapshot();

    Assertions.assertTrue(timestamp.getSignedMeta().getSnapshotMeta().getHashes().isEmpty());
    Assertions.assertTrue(timestamp.getSignedMeta().getSnapshotMeta().getLength().isEmpty());
    Assertions.assertTrue(
        snapshot.getSignedMeta().getMeta().get("targets.json").getHashes().isEmpty());
    Assertions.assertTrue(
        snapshot.getSignedMeta().getMeta().get("targets.json").getLength().isEmpty());
  }

  @Test
  public void canCreateMultipleUpdaters() throws IOException {
    createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
    createTimeStaticUpdater(localStorePath, UPDATER_SYNTHETIC_TRUSTED_ROOT);
  }

  @Test
  public void testVerifyDelegate_mixedP256AndP384Threshold() throws Exception {
    byte[] material = "canonical-tuf-metadata".getBytes(StandardCharsets.UTF_8);

    KeyPair p256KeyPair = generateEcKeyPair("secp256r1");
    KeyPair p384KeyPair1 = generateEcKeyPair("secp384r1");
    KeyPair p384KeyPair2 = generateEcKeyPair("secp384r1");

    String k1 = "p256-key-1";
    String k2 = "p384-key-1";
    String k3 = "p384-key-2";

    Map<String, Key> publicKeys =
        ImmutableMap.of(
            k1, ecTufKey(p256KeyPair.getPublic(), "ecdsa-sha2-nistp256"),
            k2, ecTufKey(p384KeyPair1.getPublic(), "ecdsa-sha2-nistp384"),
            k3, ecTufKey(p384KeyPair2.getPublic(), "ecdsa-sha2-nistp384"));

    List<Signature> sigs =
        ImmutableList.of(
            ImmutableSignature.builder()
                .keyId(k1)
                .signature(signHex(p256KeyPair, "SHA256withECDSA", material))
                .build(),
            ImmutableSignature.builder()
                .keyId(k2)
                .signature(signHex(p384KeyPair1, "SHA384withECDSA", material))
                .build(),
            ImmutableSignature.builder()
                .keyId(k3)
                .signature(signHex(p384KeyPair2, "SHA384withECDSA", material))
                .build());

    Role role = ImmutableRootRole.builder().addKeyids(k1, k2, k3).threshold(3).build();
    var updater = Updater.builder().setVerifiers(Verifiers::newVerifier).build();
    assertDoesNotThrow(() -> updater.verifyDelegate(sigs, publicKeys, role, material));
  }

  @ParameterizedTest
  @ValueSource(ints = {0, -1, Integer.MIN_VALUE})
  public void testVerifyDelegate_invalidThreshold_throwsTufException(int threshold) {
    Role invalidRole =
        new Role() {
          @Override
          public List<String> getKeyids() {
            return ImmutableList.of();
          }

          @Override
          public int getThreshold() {
            return threshold;
          }
        };
    var ex =
        assertThrowsExactly(
            TufException.class,
            () ->
                createAlwaysVerifyingUpdater()
                    .verifyDelegate(
                        ImmutableList.of(),
                        ImmutableMap.of(),
                        invalidRole,
                        "payload".getBytes(StandardCharsets.UTF_8)));
    assertThat(ex.getMessage()).contains("Role threshold must be at least 1, got " + threshold);
  }

  @Test
  public void testUpdateRoot_timestampRoleZeroThreshold_rejectedWithoutPersisting()
      throws Exception {
    JsonObject rootJson =
        JsonParser.parseString(Files.readString(UPDATER_SYNTHETIC_TRUSTED_ROOT)).getAsJsonObject();
    rootJson
        .getAsJsonObject("signed")
        .getAsJsonObject("roles")
        .getAsJsonObject(RootRole.TIMESTAMP)
        .addProperty("threshold", 0);
    Path invalidRoot = localStorePath.resolve("invalid-root.json");
    Files.writeString(invalidRoot, rootJson.toString());

    var updater = createTimeStaticUpdater(localStorePath, invalidRoot);
    JsonParseException ex = assertThrows(JsonParseException.class, updater::updateRoot);
    Throwable rootCause = Throwables.getRootCause(ex);
    assertInstanceOf(IllegalStateException.class, rootCause);
    assertEquals("Role threshold must be at least 1, got 0", rootCause.getMessage());
    assertFalse(Files.exists(localStorePath.resolve("root.json")));
  }

  private static KeyPair generateEcKeyPair(String curveName) throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
    keyGen.initialize(new ECGenParameterSpec(curveName));
    return keyGen.generateKeyPair();
  }

  private static Key ecTufKey(PublicKey publicKey, String scheme) throws IOException {
    StringWriter sw = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(sw)) {
      writer.writeObject(publicKey);
    }
    return ImmutableKey.builder()
        .keyType("ecdsa")
        .scheme(scheme)
        .putKeyVal("public", sw.toString())
        .build();
  }

  private static String signHex(KeyPair keyPair, String algorithm, byte[] payload)
      throws Exception {
    var signer = java.security.Signature.getInstance(algorithm);
    signer.initSign(keyPair.getPrivate());
    signer.update(payload);
    return Hex.toHexString(signer.sign());
  }

  static Key newKey(String keyContents) {
    return ImmutableKey.builder()
        .keyType("ecdsa-sha2-nistp256")
        .addKeyIdHashAlgorithms("sha256", "sha513")
        .scheme("ecdsa-sha2-nistp256")
        .putKeyVal("public", keyContents)
        .build();
  }

  private static Updater createTimeStaticUpdater(Path localStore, Path trustedRootFile)
      throws IOException {
    return createTimeStaticUpdater(localStore, trustedRootFile, TEST_STATIC_UPDATE_TIME);
  }

  private static Updater createTimeStaticUpdater(Path localStore, Path trustedRootFile, String time)
      throws IOException {
    var fsTufStore = FileSystemTufStore.newFileSystemStore(localStore);
    return Updater.builder()
        .setClock(Clock.fixed(Instant.parse(time), ZoneOffset.UTC))
        .setVerifiers(Verifiers::newVerifier)
        .setMetaFetcher(MetaFetcher.newFetcher(HttpFetcher.newFetcher(URI.create(remoteUrl))))
        .setTargetFetcher(
            HttpFetcher.newFetcher(URIFormat.appendPath(URI.create(remoteUrl), "targets/")))
        .setTrustedRootPath(RootProvider.fromFile(trustedRootFile))
        .setTrustedMetaStore(
            TrustedMetaStore.newTrustedMetaStore(
                PassthroughCacheMetaStore.newPassthroughMetaCache(fsTufStore)))
        .setTargetStore(fsTufStore)
        .build();
  }

  private static Updater createAlwaysVerifyingUpdater() {
    return Updater.builder().setVerifiers(ALWAYS_VERIFIES).build();
  }

  /**
   * Setup a test mirror.
   *
   * @param repoName the directory under test/resources/dev/sigstore/tuf where the test data
   *     resides.
   * @param files files from the test data set to copy into the mirror
   */
  private static void setupMirror(String repoName, String... files) throws IOException {
    TestResources.setupRepoFiles(repoName, localMirrorPath, files);
  }

  private void assertStoreContains(String resource) {
    assertTrue(
        localStorePath.resolve(resource).toFile().exists(),
        "The local store was expected to contain: " + resource);
  }

  @AfterEach
  void clearLocalMirror() throws IOException {
    try (var paths = Files.walk(localMirrorPath)) {
      for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
        if (!path.equals(localMirrorPath)) {
          Files.delete(path);
        }
      }
    }
  }

  @AfterAll
  static void shutdownRemoteResourceServer() throws IOException {
    remote.shutdown();
  }

  public static final Verifiers.Supplier ALWAYS_VERIFIES =
      (key) -> (Verifier) (artifactDigest, signature) -> true;
  public static final Verifiers.Supplier ALWAYS_FAILS =
      (key) -> (Verifier) (artifactDigest, signature) -> false;
}
