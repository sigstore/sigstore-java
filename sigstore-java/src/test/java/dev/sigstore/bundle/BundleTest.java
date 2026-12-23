/*
 * Copyright 2026 The Sigstore Authors.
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
package dev.sigstore.bundle;

import com.google.common.io.Resources;
import dev.sigstore.rekor.client.ImmutableRekorEntry;
import dev.sigstore.rekor.client.ImmutableVerification;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class BundleTest {

  @Test
  public void checkAtLeastOneTimestamp_emptySetRejected() throws Exception {
    var baseBundle = readBundle("dev/sigstore/samples/bundles/bundle.sigstore");
    var baseEntry = baseBundle.getEntries().get(0);
    var entryWithEmptySet =
        ImmutableRekorEntry.builder()
            .from(baseEntry)
            .verification(
                ImmutableVerification.builder()
                    .from(baseEntry.getVerification())
                    .signedEntryTimestamp("")
                    .build())
            .build();

    var ex =
        Assertions.assertThrows(
            IllegalStateException.class,
            () ->
                ImmutableBundle.builder()
                    .from(baseBundle)
                    .entries(List.of(entryWithEmptySet))
                    .build());
    Assertions.assertEquals(
        "No timestamp verification (set, timestamp) was provided", ex.getMessage());
  }

  @Test
  public void toJson_emptySetOmitsInclusionPromise() throws Exception {
    var baseBundle = readBundle("dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore");
    var baseEntry = baseBundle.getEntries().get(0);
    var entryWithEmptySet =
        ImmutableRekorEntry.builder()
            .from(baseEntry)
            .verification(
                ImmutableVerification.builder()
                    .from(baseEntry.getVerification())
                    .signedEntryTimestamp("")
                    .build())
            .build();
    var bundle =
        ImmutableBundle.builder().from(baseBundle).entries(List.of(entryWithEmptySet)).build();

    var proto = BundleWriter.createBundleBuilder(bundle).build();
    Assertions.assertFalse(proto.getVerificationMaterial().getTlogEntries(0).hasInclusionPromise());

    var roundTripped = Bundle.from(new StringReader(bundle.toJson()));
    Assertions.assertNull(
        roundTripped.getEntries().get(0).getVerification().getSignedEntryTimestamp());
  }

  private static Bundle readBundle(String resourcePath) throws Exception {
    try (var reader =
        new InputStreamReader(
            Resources.getResource(resourcePath).openStream(), StandardCharsets.UTF_8)) {
      return Bundle.from(reader);
    }
  }
}
