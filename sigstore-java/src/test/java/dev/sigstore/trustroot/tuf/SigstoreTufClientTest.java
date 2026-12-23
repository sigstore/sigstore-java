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

import com.google.protobuf.util.JsonFormat;
import dev.sigstore.proto.trustroot.v1.ServiceConfiguration;
import dev.sigstore.proto.trustroot.v1.ServiceSelector;
import dev.sigstore.proto.trustroot.v1.SigningConfig;
import dev.sigstore.proto.trustroot.v1.TrustedRoot;
import dev.sigstore.trustroot.SigstoreConfigurationException;
import dev.sigstore.trustroot.SigstoreSigningConfig;
import dev.sigstore.trustroot.SigstoreTrustedRoot;
import dev.sigstore.tuf.TargetStore;
import dev.sigstore.tuf.TufException;
import dev.sigstore.tuf.Updater;
import dev.sigstore.tuf.json.TufGsonSupplier;
import dev.sigstore.tuf.model.Root;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.mockito.stubbing.Answer;

class SigstoreTufClientTest {

  @TempDir Path localStorePath;

  @Test
  public void testUpdate_publicGoodHasTrustedRootJson() throws Exception {
    var client =
        SigstoreTufClient.builder()
            .usePublicGoodInstance()
            .tufCacheLocation(localStorePath)
            .build();
    client.forceUpdate();

    assertTrustedRootValid(client.getSigstoreTrustedRoot());
  }

  @Test
  public void testUpdate_publicGoodHasSigningConfigV02() throws Exception {
    var client =
        SigstoreTufClient.builder()
            .usePublicGoodInstance()
            .tufCacheLocation(localStorePath)
            .build();
    client.forceUpdate();

    assertSigningConfigValid(client.getSigstoreSigningConfig());
  }

  @Test
  public void testUpdate_stagingHasTrustedRootJson() throws Exception {
    var client =
        SigstoreTufClient.builder().useStagingInstance().tufCacheLocation(localStorePath).build();
    client.forceUpdate();

    assertTrustedRootValid(client.getSigstoreTrustedRoot());
  }

  @Test
  public void testUpdate_stagingHasSigningConfigV02() throws Exception {
    var client =
        SigstoreTufClient.builder().useStagingInstance().tufCacheLocation(localStorePath).build();
    client.forceUpdate();

    assertSigningConfigValid(client.getSigstoreSigningConfig());
  }

  @Test
  public void testUpdate_v2StagingHasTrustedRootJson() throws Exception {
    var client =
        SigstoreTufClient.builder().useV2StagingInstance().tufCacheLocation(localStorePath).build();
    client.forceUpdate();

    var trustedRoot = client.getSigstoreTrustedRoot();
    Assertions.assertNotNull(trustedRoot);
    assertNonEmpty(trustedRoot.getTLogs());
  }

  @Test
  public void testUpdate_v2StagingHasSigningConfigV02() throws Exception {
    var client =
        SigstoreTufClient.builder().useV2StagingInstance().tufCacheLocation(localStorePath).build();
    client.forceUpdate();

    var signingConfig = client.getSigstoreSigningConfig();
    Assertions.assertNotNull(signingConfig);
    assertNonEmpty(signingConfig.getTLogs());
    assertNonEmpty(signingConfig.getOidcProviders());
  }

  private void assertTrustedRootValid(SigstoreTrustedRoot trustedRoot) {
    Assertions.assertNotNull(trustedRoot);

    for (var tlog : trustedRoot.getTLogs()) {
      Assertions.assertDoesNotThrow(() -> tlog.getPublicKey().toJavaPublicKey());
    }

    for (var ctlog : trustedRoot.getCTLogs()) {
      Assertions.assertDoesNotThrow(() -> ctlog.getPublicKey().toJavaPublicKey());
    }
  }

  private void assertSigningConfigValid(SigstoreSigningConfig signingConfig) {
    Assertions.assertNotNull(signingConfig);

    assertNonEmpty(signingConfig.getCas());
    assertNonEmpty(signingConfig.getTsas());
    assertNonEmpty(signingConfig.getTLogs());
    assertNonEmpty(signingConfig.getOidcProviders());
  }

  @Test
  public void testUpdate_updateWhenCacheInvalid() throws Exception {
    var mockUpdater = mockUpdater();
    var client = new SigstoreTufClient(mockUpdater, Duration.ofSeconds(2));

    client.update();
    Thread.sleep(3000);
    client.update();
    Mockito.verify(mockUpdater, Mockito.times(2)).update();
  }

  @Test
  public void testUpdate_noUpdateWhenCacheValid() throws Exception {
    var mockUpdater = mockUpdater();
    var client = new SigstoreTufClient(mockUpdater, Duration.ofSeconds(2));

    client.update();
    client.update();
    Mockito.verify(mockUpdater, Mockito.times(1)).update();
  }

  @Test
  public void testForceUpdate_wrapsTufException() throws Exception {
    var mockUpdater = Mockito.mock(Updater.class);
    var tufException = new TufException("verification failed");
    Mockito.doThrow(tufException).when(mockUpdater).update();
    var client = new SigstoreTufClient(mockUpdater, Duration.ofSeconds(2));

    var ex = Assertions.assertThrows(SigstoreConfigurationException.class, client::forceUpdate);
    Assertions.assertSame(tufException, ex.getCause());
  }

  private static Updater mockUpdater() throws IOException {
    var serviceConfig = ServiceConfiguration.newBuilder().setSelector(ServiceSelector.ANY).build();
    var trustRootBytes =
        JsonFormat.printer().print(TrustedRoot.newBuilder()).getBytes(StandardCharsets.UTF_8);
    var signingConfigBytes =
        JsonFormat.printer()
            .print(
                SigningConfig.newBuilder()
                    .setMediaType(SigstoreSigningConfig.MEDIA_TYPE)
                    .setTsaConfig(serviceConfig)
                    .setRekorTlogConfig(serviceConfig))
            .getBytes(StandardCharsets.UTF_8);
    var mockUpdater = Mockito.mock(Updater.class);
    var mockTargetStore = Mockito.mock(TargetStore.class);
    Mockito.when(mockTargetStore.getTargetInputSteam(SigstoreTufClient.TRUST_ROOT_FILENAME))
        .thenAnswer((Answer<InputStream>) invocation -> new ByteArrayInputStream(trustRootBytes));
    Mockito.when(mockTargetStore.getTargetInputSteam(SigstoreTufClient.SIGNING_CONFIG_FILENAME))
        .thenAnswer(
            (Answer<InputStream>) invocation -> new ByteArrayInputStream(signingConfigBytes));
    Mockito.when(mockUpdater.getTargetStore()).thenReturn(mockTargetStore);

    return mockUpdater;
  }

  @Test
  public void testBundledRoots_validAndDistinct() throws Exception {
    String prodJson = SigstoreTufClient.publicGoodRootProvider().get();
    String stagingJson = SigstoreTufClient.stagingRootProvider().get();
    String v2StagingJson = SigstoreTufClient.v2StagingRootProvider().get();

    Assertions.assertFalse(prodJson.isEmpty());
    Assertions.assertFalse(stagingJson.isEmpty());
    Assertions.assertFalse(v2StagingJson.isEmpty());
    Assertions.assertNotEquals(prodJson, stagingJson);
    Assertions.assertNotEquals(prodJson, v2StagingJson);
    Assertions.assertNotEquals(stagingJson, v2StagingJson);

    Root prodRoot = TufGsonSupplier.TUF_GSON.get().fromJson(prodJson, Root.class);
    Root stagingRoot = TufGsonSupplier.TUF_GSON.get().fromJson(stagingJson, Root.class);
    Root v2StagingRoot = TufGsonSupplier.TUF_GSON.get().fromJson(v2StagingJson, Root.class);
    Assertions.assertEquals("root", prodRoot.getSignedMeta().getType());
    Assertions.assertEquals("root", stagingRoot.getSignedMeta().getType());
    Assertions.assertEquals("root", v2StagingRoot.getSignedMeta().getType());
    Assertions.assertTrue(
        Collections.disjoint(
            prodRoot.getSignedMeta().getKeys().keySet(),
            stagingRoot.getSignedMeta().getKeys().keySet()),
        "Prod and staging TUF root key sets should be disjoint");
    Assertions.assertTrue(
        Collections.disjoint(
            prodRoot.getSignedMeta().getKeys().keySet(),
            v2StagingRoot.getSignedMeta().getKeys().keySet()),
        "Prod and v2 staging TUF root key sets should be disjoint");
    Assertions.assertTrue(
        Collections.disjoint(
            stagingRoot.getSignedMeta().getKeys().keySet(),
            v2StagingRoot.getSignedMeta().getKeys().keySet()),
        "Staging and v2 staging TUF root key sets should be disjoint");
  }

  @Test
  public void testBundledRoots_loadWithoutContextClassLoader() throws Exception {
    Thread current = Thread.currentThread();
    ClassLoader original = current.getContextClassLoader();
    try {
      current.setContextClassLoader(null);
      Assertions.assertFalse(SigstoreTufClient.publicGoodRootProvider().get().isEmpty());
      Assertions.assertFalse(SigstoreTufClient.stagingRootProvider().get().isEmpty());
      Assertions.assertFalse(SigstoreTufClient.v2StagingRootProvider().get().isEmpty());
    } finally {
      current.setContextClassLoader(original);
    }
  }

  @Test
  public void testBuilder_tufCacheLocationPreservedRegardlessOfOrder() {
    var stagingAfterCache =
        SigstoreTufClient.builder().tufCacheLocation(localStorePath).useStagingInstance();
    Assertions.assertEquals(localStorePath, stagingAfterCache.resolveTufCacheLocation());

    var stagingBeforeCache =
        SigstoreTufClient.builder().useStagingInstance().tufCacheLocation(localStorePath);
    Assertions.assertEquals(localStorePath, stagingBeforeCache.resolveTufCacheLocation());

    var prodAfterCache =
        SigstoreTufClient.builder().tufCacheLocation(localStorePath).usePublicGoodInstance();
    Assertions.assertEquals(localStorePath, prodAfterCache.resolveTufCacheLocation());

    var v2StagingAfterCache =
        SigstoreTufClient.builder().tufCacheLocation(localStorePath).useV2StagingInstance();
    Assertions.assertEquals(localStorePath, v2StagingAfterCache.resolveTufCacheLocation());

    var defaultProd = SigstoreTufClient.builder().usePublicGoodInstance().resolveTufCacheLocation();
    var defaultStaging = SigstoreTufClient.builder().useStagingInstance().resolveTufCacheLocation();
    var defaultV2Staging =
        SigstoreTufClient.builder().useV2StagingInstance().resolveTufCacheLocation();
    Assertions.assertNotEquals(defaultProd, defaultStaging);
    Assertions.assertNotEquals(defaultProd, defaultV2Staging);
    Assertions.assertNotEquals(defaultStaging, defaultV2Staging);
  }

  @Test
  public void testBuilder_customMirrorRequiresExplicitCacheLocation() throws Exception {
    var builder =
        SigstoreTufClient.builder()
            .tufMirror(URI.create("https://example.com"), TufRootProvider.fromString("{}"));
    Assertions.assertThrows(IllegalStateException.class, builder::build);
    Assertions.assertNotNull(builder.tufCacheLocation(localStorePath).build());
  }

  private <T> void assertNonEmpty(List<T> list) {
    Assertions.assertNotNull(list);
    Assertions.assertFalse(list.isEmpty());
  }
}
