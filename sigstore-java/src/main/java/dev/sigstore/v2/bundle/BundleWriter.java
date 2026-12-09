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

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.util.JsonFormat;

class BundleWriter {
  static final JsonFormat.Printer JSON_PRINTER = JsonFormat.printer();

  /**
   * Generates Sigstore Bundle JSON from {@link Bundle}.
   *
   * @param bundle Keyless signing result as a bundle.
   * @return Sigstore Bundle in JSON format
   */
  static String writeBundle(Bundle bundle) {
    var protoBundle = createBundleBuilder(bundle).build();
    try {
      return JSON_PRINTER.print(protoBundle);
    } catch (InvalidProtocolBufferException e) {
      throw new IllegalArgumentException(
          "Can't serialize signing result to Sigstore Bundle JSON", e);
    }
  }

  /**
   * Generates Sigstore Bundle Builder from {@link Bundle}.
   *
   * @param bundle Keyless signing result.
   * @return Sigstore Bundle in protobuf builder format
   */
  static dev.sigstore.proto.bundle.v2.Bundle.Builder createBundleBuilder(Bundle bundle) {
    var transparencyLogProofProto =
        dev.sigstore.proto.bundle.v2.TransparencyLogProof.newBuilder()
            .setProof(ByteString.copyFromUtf8(bundle.getTransparencyLogProof().toProofString()))
            .build();

    var verificationMaterialProto =
        dev.sigstore.proto.bundle.v2.VerificationMaterial.newBuilder()
            .setTransparencyLogProof(transparencyLogProofProto)
            .build();

    var bundleBuilder =
        dev.sigstore.proto.bundle.v2.Bundle.newBuilder()
            .setMediaType(bundle.getMediaType())
            .setVerificationMaterial(verificationMaterialProto);
    bundle
        .getPayload()
        .ifPresent(
            payload ->
                bundleBuilder.setPayload(
                    dev.sigstore.proto.bundle.v2.Payload.newBuilder()
                        .setPayloadType(payload.getPayloadType())
                        .setPayload(ByteString.copyFrom(payload.getPayload()))));
    return bundleBuilder;
  }
}
