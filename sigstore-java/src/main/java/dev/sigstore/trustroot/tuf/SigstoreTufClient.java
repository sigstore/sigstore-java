/*
 * Copyright 2023 The Sigstore Authors.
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
package dev.sigstore.trustroot.tuf;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Preconditions;
import dev.sigstore.common.json.JsonParseException;
import dev.sigstore.http.URIFormat;
import dev.sigstore.trustroot.SigstoreConfigurationException;
import dev.sigstore.trustroot.SigstoreSigningConfig;
import dev.sigstore.trustroot.SigstoreTrustedRoot;
import dev.sigstore.tuf.FileSystemTufStore;
import dev.sigstore.tuf.HttpFetcher;
import dev.sigstore.tuf.MetaFetcher;
import dev.sigstore.tuf.PassthroughCacheMetaStore;
import dev.sigstore.tuf.TrustedMetaStore;
import dev.sigstore.tuf.TufException;
import dev.sigstore.tuf.Updater;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.util.function.Supplier;

/**
 * Wrapper around {@code dev.sigstore.tuf.Updater} that provides access to sigstore specific
 * metadata items in a convenient API.
 */
public class SigstoreTufClient {

  @VisibleForTesting static final String TRUST_ROOT_FILENAME = "trusted_root.json";
  @VisibleForTesting static final String SIGNING_CONFIG_FILENAME = "signing_config.v0.2.json";

  /**
   * @deprecated Use {@link #publicGoodRootProvider()} instead.
   */
  @Deprecated
  public static final String PUBLIC_GOOD_ROOT_RESOURCE =
      "dev/sigstore/trustroot/tuf/sigstore-tuf-root/root.json";

  /**
   * @deprecated Use {@link #stagingRootProvider()} instead.
   */
  @Deprecated
  public static final String STAGING_ROOT_RESOURCE =
      "dev/sigstore/trustroot/tuf/tuf-root-staging/root.json";

  private static final String V2_STAGING_ROOT_RESOURCE =
      "dev/sigstore/trustroot/tuf/tuf-root-v2-staging/root.json";

  private final Updater updater;
  private Instant lastUpdate;
  private SigstoreTrustedRoot sigstoreTrustedRoot;
  private SigstoreSigningConfig sigstoreSigningConfig;
  private final Duration cacheValidity;

  @VisibleForTesting
  SigstoreTufClient(Updater updater, Duration cacheValidity) {
    this.updater = updater;
    this.cacheValidity = cacheValidity;
  }

  public static TufRootProvider publicGoodRootProvider() {
    return fromBundledResource("/" + PUBLIC_GOOD_ROOT_RESOURCE);
  }

  public static TufRootProvider stagingRootProvider() {
    return fromBundledResource("/" + STAGING_ROOT_RESOURCE);
  }

  public static TufRootProvider v2StagingRootProvider() {
    return fromBundledResource("/" + V2_STAGING_ROOT_RESOURCE);
  }

  private static TufRootProvider fromBundledResource(String resourcePath) {
    return () -> {
      try (InputStream is = SigstoreTufClient.class.getResourceAsStream(resourcePath)) {
        if (is == null) {
          throw new IOException("Bundled TUF root resource not found: " + resourcePath);
        }
        return new String(is.readAllBytes(), StandardCharsets.UTF_8);
      }
    };
  }

  public static Builder builder() {
    return new Builder();
  }

  public static class Builder {
    Duration cacheValidity = Duration.ofDays(1);
    private Path tufCacheLocation;
    private Supplier<Path> defaultTufCacheLocation;

    private URI remoteMirror;
    private TufRootProvider trustedRoot;

    public Builder usePublicGoodInstance() {
      if (remoteMirror != null || trustedRoot != null) {
        throw new IllegalStateException(
            "Using public good after configuring remoteMirror and trustedRoot");
      }
      tufMirror(URI.create("https://tuf-repo-cdn.sigstore.dev/"), publicGoodRootProvider());
      defaultTufCacheLocation =
          () -> Path.of(System.getProperty("user.home")).resolve(".sigstore-java").resolve("root");
      return this;
    }

    public Builder useStagingInstance() {
      if (remoteMirror != null || trustedRoot != null) {
        throw new IllegalStateException(
            "Using staging after configuring remoteMirror and trustedRoot");
      }
      tufMirror(URI.create("https://tuf-repo-cdn.sigstage.dev"), stagingRootProvider());
      defaultTufCacheLocation =
          () ->
              Path.of(System.getProperty("user.home"))
                  .resolve(".sigstore-java")
                  .resolve("staging")
                  .resolve("root");
      return this;
    }

    public Builder useV2StagingInstance() {
      if (remoteMirror != null || trustedRoot != null) {
        throw new IllegalStateException(
            "Using v2 staging after configuring remoteMirror and trustedRoot");
      }
      tufMirror(URI.create("https://tuf.v2.sigstage.dev"), v2StagingRootProvider());
      defaultTufCacheLocation =
          () ->
              Path.of(System.getProperty("user.home"))
                  .resolve(".sigstore-java")
                  .resolve("v2-staging")
                  .resolve("root");
      return this;
    }

    public Builder tufMirror(URI mirror, TufRootProvider trustedRoot) {
      this.remoteMirror = Preconditions.checkNotNull(mirror, "mirror must not be null");
      this.trustedRoot = Preconditions.checkNotNull(trustedRoot, "trustedRoot must not be null");
      return this;
    }

    public Builder cacheValidity(Duration duration) {
      this.cacheValidity = Preconditions.checkNotNull(duration, "duration must not be null");
      return this;
    }

    public Builder tufCacheLocation(Path location) {
      this.tufCacheLocation = Preconditions.checkNotNull(location, "location must not be null");
      return this;
    }

    @VisibleForTesting
    Path resolveTufCacheLocation() {
      if (tufCacheLocation != null) {
        return tufCacheLocation;
      }
      return defaultTufCacheLocation != null ? defaultTufCacheLocation.get() : null;
    }

    public SigstoreTufClient build() throws IOException {
      Preconditions.checkState(!cacheValidity.isNegative(), "cacheValidity must be non negative");
      Preconditions.checkNotNull(remoteMirror);
      Preconditions.checkNotNull(trustedRoot);
      Path cacheLocation = resolveTufCacheLocation();
      Preconditions.checkState(
          cacheLocation != null,
          "tufCacheLocation must be configured when using a custom TUF mirror");
      if (!Files.isDirectory(cacheLocation)) {
        Files.createDirectories(cacheLocation);
      }
      var remoteTargetsLocation = URIFormat.appendPath(remoteMirror, "targets");
      var filesystemTufStore = FileSystemTufStore.newFileSystemStore(cacheLocation);
      var tufUpdater =
          Updater.builder()
              .setTrustedRootPath(trustedRoot::get)
              .setTrustedMetaStore(
                  TrustedMetaStore.newTrustedMetaStore(
                      PassthroughCacheMetaStore.newPassthroughMetaCache(filesystemTufStore)))
              .setTargetStore(filesystemTufStore)
              .setMetaFetcher(MetaFetcher.newFetcher(HttpFetcher.newFetcher(remoteMirror)))
              .setTargetFetcher(HttpFetcher.newFetcher(remoteTargetsLocation))
              .build();
      return new SigstoreTufClient(tufUpdater, cacheValidity);
    }
  }

  /**
   * Update the tuf metadata if the cache has not been updated for at least {@code cacheValidity}
   * defined on the client.
   */
  public void update() throws SigstoreConfigurationException {
    if (lastUpdate == null
        || Duration.between(lastUpdate, Instant.now()).compareTo(cacheValidity) > 0) {
      this.forceUpdate();
    }
  }

  /** Force an update, ignoring any cache validity. */
  public void forceUpdate() throws SigstoreConfigurationException {
    try {
      updater.update();
    } catch (IOException
        | NoSuchAlgorithmException
        | InvalidKeySpecException
        | InvalidKeyException
        | JsonParseException
        | TufException ex) {
      throw new SigstoreConfigurationException("TUF repo failed to update", ex);
    }
    lastUpdate = Instant.now();
    try {
      sigstoreTrustedRoot =
          SigstoreTrustedRoot.from(
              updater.getTargetStore().getTargetInputSteam(TRUST_ROOT_FILENAME));
    } catch (IOException ex) {
      throw new SigstoreConfigurationException("Failed to read trusted root from target store", ex);
    }
    try {
      sigstoreSigningConfig =
          SigstoreSigningConfig.from(
              updater.getTargetStore().getTargetInputSteam(SIGNING_CONFIG_FILENAME));
    } catch (IOException ex) {
      throw new SigstoreConfigurationException(
          "Failed to read signing config from target store", ex);
    }
  }

  public SigstoreTrustedRoot getSigstoreTrustedRoot() {
    return sigstoreTrustedRoot;
  }

  public SigstoreSigningConfig getSigstoreSigningConfig() {
    return sigstoreSigningConfig;
  }
}
