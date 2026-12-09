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
package dev.sigstore.v2.bundle;

import dev.sigstore.bundle.BundleParseException;
import dev.sigstore.bundle.ImmutableDsseEnvelope;
import dev.sigstore.v2.rekor.client.TransparencyLogProof;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import org.immutables.value.Value.Default;
import org.immutables.value.Value.Immutable;
import org.immutables.value.Value.Lazy;

/**
 * A representation of sigstore signing materials. See <a
 * href="https://github.com/sigstore/protobuf-specs/blob/main/protos/sigstore_bundle_v2.proto">protobuf-specs</a>
 */
@Immutable
public abstract class Bundle {

  public static final String BUNDLE_V_2_0 = "application/vnd.dev.sigstore.bundle.v2.0+json";

  /** The bundle version */
  @Default
  public String getMediaType() {
    return BUNDLE_V_2_0;
  }

  /** The entry in the rekor transparency log. */
  public abstract TransparencyLogProof getTransparencyLogProof();

  /** A DSSE payload that may contain arbitrary content */
  public abstract Optional<Payload> getPayload();

  @Immutable
  public interface Payload {

    /** Information on how to interpret the payload */
    String getPayloadType();

    /** An arbitrary payload that does not need to be parsed to be validated */
    byte[] getPayload();

    /**
     * The "Pre-Authentication Encoding" of this statement. The transparency log entry is generated
     * over the sha256 digest of this content.
     */
    default byte[] getPAE() {
      return ImmutableDsseEnvelope.builder()
          .payloadType(getPayloadType())
          .payload(getPayload())
          .build()
          .getPAE();
    }
  }

  /** Read a json formatted bundle. */
  public static Bundle from(Reader bundleJson) throws BundleParseException {
    return BundleReader.readBundle(bundleJson);
  }

  /** Read a json formatted bundle from a file. */
  public static Bundle from(Path file, Charset cs) throws BundleParseException, IOException {
    return BundleReader.readBundle(Files.newBufferedReader(file, cs));
  }

  /** Read a json formatted bundle from a file. */
  public static Bundle from(Path file) throws BundleParseException, IOException {
    return from(file, StandardCharsets.UTF_8);
  }

  @Lazy
  public String toJson() {
    return BundleWriter.writeBundle(this);
  }
}
