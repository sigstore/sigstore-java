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
package dev.sigstore.oidc.client;

import com.gargoylesoftware.htmlunit.WebClient;
import com.google.common.io.Resources;
import dev.sigstore.testing.MockOAuth2ServerExtension;
import dev.sigstore.trustroot.Service;
import io.github.netmikey.logunit.api.LogCapturer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import no.nav.security.mock.oauth2.MockOAuth2Server;
import no.nav.security.mock.oauth2.OAuth2Config;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.slf4j.event.Level;

public class WebOidcClientTest {

  @RegisterExtension
  private static final MockOAuth2ServerExtension server = new MockOAuth2ServerExtension();

  @RegisterExtension
  LogCapturer logs = LogCapturer.create().captureForType(WebOidcClient.class, Level.DEBUG);

  @Test
  public void testAuthFlow() throws OidcException {
    try (var webClient = new WebClient()) {
      var oidcClient =
          WebOidcClient.builder()
              .setIssuer(Service.of(URI.create(server.getIssuer()), 1))
              .setBrowser(webClient::getPage)
              .build();

      var eid = oidcClient.getIDToken(System.getenv());
      Assertions.assertEquals(
          MockOAuth2ServerExtension.DEFAULT_CONFIGURED_EMAIL, eid.getSubjectAlternativeName());
    }
  }

  @Test
  public void testAuthFlow_verifyTokenDisabled() throws Exception {
    // the mock server signs tokens with ES384, which IdTokenVerifier does not support
    String config =
        Resources.toString(
            Resources.getResource("dev/sigstore/oidc/server/config-es384.json"),
            StandardCharsets.UTF_8);
    var es384Server = new MockOAuth2Server(OAuth2Config.Companion.fromJson(config));
    es384Server.start();

    try (var webClient = new WebClient()) {
      var issuer = Service.of(es384Server.issuerUrl("test-default").uri(), 1);
      var oidcClient =
          WebOidcClient.builder().setIssuer(issuer).setBrowser(webClient::getPage).build();
      var exception =
          Assertions.assertThrows(OidcException.class, () -> oidcClient.getIDToken(Map.of()));
      Assertions.assertEquals("id token could not be verified", exception.getMessage());

      var noVerifyClient =
          WebOidcClient.builder()
              .setIssuer(issuer)
              .setBrowser(webClient::getPage)
              .setVerifyToken(false)
              .build();
      var eid = noVerifyClient.getIDToken(Map.of());
      Assertions.assertEquals(
          MockOAuth2ServerExtension.DEFAULT_CONFIGURED_EMAIL, eid.getSubjectAlternativeName());
    } finally {
      es384Server.shutdown();
    }
  }

  @Test
  public void isEnabled_CI() {
    var client =
        WebOidcClient.builder()
            .setIssuer(Service.of(URI.create("https://nonsense.com"), 1))
            .build();
    Assertions.assertFalse(client.isEnabled(Map.of("CI", "true")));
    logs.assertContains("Skipping browser based oidc provider because CI detected");
  }

  @Test
  public void isEnabled_notCI() {
    var client =
        WebOidcClient.builder()
            .setIssuer(Service.of(URI.create("https://nonsense.com"), 1))
            .build();
    Assertions.assertTrue(client.isEnabled(Map.of("CI", "false")));
  }
}
