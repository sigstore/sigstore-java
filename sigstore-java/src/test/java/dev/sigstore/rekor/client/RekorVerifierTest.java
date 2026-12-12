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
package dev.sigstore.rekor.client;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.common.hash.Hashing;
import com.google.common.io.Resources;
import com.google.common.primitives.Bytes;
import com.google.protobuf.InvalidProtocolBufferException;
import dev.sigstore.json.GsonSupplier;
import dev.sigstore.json.ProtoJson;
import dev.sigstore.proto.ProtoMutators;
import dev.sigstore.proto.rekor.v1.TransparencyLogEntry;
import dev.sigstore.trustroot.ImmutableLogId;
import dev.sigstore.trustroot.ImmutablePublicKey;
import dev.sigstore.trustroot.ImmutableTransparencyLog;
import dev.sigstore.trustroot.ImmutableValidFor;
import dev.sigstore.trustroot.SigstoreTrustedRoot;
import dev.sigstore.trustroot.TransparencyLog;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class RekorVerifierTest {
  public static SigstoreTrustedRoot trustRoot;
  public static String entryV1;
  public static String entryV2;

  @BeforeEach
  public void loadResources() throws IOException {
    entryV1 =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/rekor-response/valid/entry.json"),
            StandardCharsets.UTF_8);
    entryV2 =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/rekor-response/valid/entry-v2.json"),
            StandardCharsets.UTF_8);
  }

  @BeforeAll
  public static void initTrustRoot() throws Exception {
    trustRoot =
        SigstoreTrustedRoot.from(
            Resources.getResource("dev/sigstore/trustroot/staging_trusted_root.json").openStream());
  }

  @Test
  public void verifyEntry_v1() throws Exception {
    var rekorEntry = getV1RekorEntry(entryV1);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    verifier.verifyEntry(rekorEntry);
  }

  @Test
  public void verifyEntry_v1_invalidSet() throws Exception {
    var invalidV1Entry = entryV1.replace("\"logIndex\": 1688", "\"logIndex\": 1700");
    var rekorEntry = getV1RekorEntry(invalidV1Entry);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals("Entry SET was not valid", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_unverifiableSet_badSignature() throws Exception {
    var rekorEntry = getV1RekorEntry(entryV1);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    // create a new entry with a SET that is not a valid signature
    var verification =
        ImmutableVerification.builder()
            .from(rekorEntry.getVerification())
            .signedEntryTimestamp("aW52YWxpZCBzaWduYXR1cmU=") // "invalid signature" in base64
            .build();
    var entryWithInvalidSet =
        ImmutableRekorEntry.builder().from(rekorEntry).verification(verification).build();

    // The verifier should fail when trying to parse the signature
    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(entryWithInvalidSet));
    Assertions.assertTrue(thrown.getMessage().startsWith("Entry SET verification failed:"));
    Assertions.assertInstanceOf(SignatureException.class, thrown.getCause());
  }

  @Test
  public void verifyEntry_v1_invalidLogId() throws Exception {
    var rekorEntry = getV1RekorEntry(entryV1);
    var entryWithInvalidLogId =
        ImmutableRekorEntry.builder().from(rekorEntry).logID("00".repeat(32)).build();
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(entryWithInvalidLogId));
    Assertions.assertEquals(
        "Log entry (logid, timestamp) does not match any provided transparency logs.",
        thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_logIdTimeMismatch() throws Exception {
    var rekorEntry = getV1RekorEntry(entryV1);
    var logId = Hex.decodeStrict(rekorEntry.getLogID());
    var tlog = TransparencyLog.find(trustRoot.getTLogs(), logId).orElseThrow();
    var retiredTlog =
        ImmutableTransparencyLog.builder()
            .from(tlog)
            .publicKey(
                ImmutablePublicKey.builder()
                    .from(tlog.getPublicKey())
                    .validFor(
                        ImmutableValidFor.builder()
                            .from(tlog.getPublicKey().getValidFor())
                            .end(rekorEntry.getIntegratedTimeInstant().minusSeconds(1))
                            .build())
                    .build())
            .build();
    var verifier = RekorVerifier.newRekorVerifier(List.of(retiredTlog));

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals(
        "Log entry (logid, timestamp) does not match any provided transparency logs.",
        thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_invalidCheckpoint_noSignatures() throws Exception {
    String signedData =
        "rekor.sigstage.dev - 108574341321668964\\n14358\\n7/pPpFdfcoKQFqZOWERBID3lMyEvlHDWOlbRmS5zRl0=\\n\\n";
    String signature =
        "— rekor.sigstage.dev 0y8wozBFAiB8OkuzdwlL6/rDEu2CsIfqmesaH/KLfmIMvlH3YTdIYgIhAPFZeXK6+b0vbWy4GSU/YZxiTpFrrzjsVOShN4LlPdZb\\n";
    String validEnvelope = signedData + signature;
    var entryWithNoSignatures = entryV1.replace(validEnvelope, signedData);
    var rekorEntry = getV1RekorEntry(entryWithNoSignatures);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals("Could not parse checkpoint from envelope", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_invalidCheckpoint_excessiveSignatures() throws Exception {
    String signedData =
        "rekor.sigstage.dev - 108574341321668964\\n14358\\n7/pPpFdfcoKQFqZOWERBID3lMyEvlHDWOlbRmS5zRl0=\\n\\n";
    String signature =
        "— rekor.sigstage.dev 0y8wozBFAiB8OkuzdwlL6/rDEu2CsIfqmesaH/KLfmIMvlH3YTdIYgIhAPFZeXK6+b0vbWy4GSU/YZxiTpFrrzjsVOShN4LlPdZb\\n";
    String validEnvelope = signedData + signature;

    var excessiveEnvelopeBuilder = new StringBuilder(signedData);
    // This constant is defined in RekorVerifier.
    final int MAX_CHECKPOINT_SIGNATURES = 20;
    for (int i = 0; i < MAX_CHECKPOINT_SIGNATURES + 1; i++) {
      excessiveEnvelopeBuilder.append(signature);
    }
    String excessiveEnvelope = excessiveEnvelopeBuilder.toString();

    var entryWithExcessiveSignatures = entryV1.replace(validEnvelope, excessiveEnvelope);

    var rekorEntry = getV1RekorEntry(entryWithExcessiveSignatures);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    assertTrue(
        thrown.getMessage().startsWith("Checkpoint contains an excessive number of signatures"));
  }

  @Test
  public void verifyEntry_v1_invalidCheckpoint_treeSizeMismatch() throws Exception {
    var entryWithMismatchedCheckpointTreeSize =
        entryV1.replace(
            "rekor.sigstage.dev - 108574341321668964\\n14358\\n",
            "rekor.sigstage.dev - 108574341321668964\\n14359\\n");
    var rekorEntry = getV1RekorEntry(entryWithMismatchedCheckpointTreeSize);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals(
        "Checkpoint tree size does not match tree size provided in inclusion proof",
        thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2() throws Exception {
    var rekorEntry = getV2RekorEntry(entryV2);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    verifier.verifyEntry(rekorEntry);
  }

  @Test
  public void verifyEntry_v2_invalidLogId() throws Exception {
    var entryMap = GsonSupplier.GSON.get().fromJson(entryV2, Map.class);

    @SuppressWarnings("unchecked")
    Map<String, Object> logIdMap = (Map<String, Object>) entryMap.get("logId");
    logIdMap.put("keyId", "invalid");

    var entryWithInvalidLogId = GsonSupplier.GSON.get().toJson(entryMap);

    var rekorEntry = getV2RekorEntry(entryWithInvalidLogId);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class,
            () -> {
              verifier.verifyEntry(rekorEntry);
            });
    Assertions.assertEquals(
        "Log entry (logid) does not match any provided transparency logs.", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2_noInclusionProof() throws Exception {
    var entryMap = GsonSupplier.GSON.get().fromJson(entryV2, Map.class);
    entryMap.remove("inclusionProof");
    var entryWithNoInclusionProof = GsonSupplier.GSON.get().toJson(entryMap);

    var rekorEntry = getV2RekorEntry(entryWithNoInclusionProof);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class,
            () -> {
              verifier.verifyEntry(rekorEntry);
            });
    Assertions.assertEquals("No inclusion proof in entry.", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2_invalidCheckpoint_invalidIdentity() throws Exception {
    var entryWithInvalidCheckpoint = entryV2.replace("sigstage", "github");
    var rekorEntry = getV2RekorEntry(entryWithInvalidCheckpoint);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class,
            () -> {
              verifier.verifyEntry(rekorEntry);
            });
    assertTrue(
        thrown
            .getMessage()
            .startsWith("No matching checkpoint signature found for transparency log"));
  }

  @Test
  public void verifyEntry_v2_invalidCheckpoint_noSignatures() throws Exception {
    String signedData =
        "log2025-alpha1.rekor.sigstage.dev\\n744\\nesdDSd9WE37oIvN7WDlJVKtt/QajruODJO7PVEwwTXs=\\n\\n";
    String signature =
        "— log2025-alpha1.rekor.sigstage.dev 8w1amdUe0s4o19zD+N8ffKDR3+mDCYIBCOX+O8gqThpWp6Rq/07hW+UpMbOdY2i6skEjvY71RebKMx2jt+Hq9JRpJAs=\\n";
    String validEnvelope = signedData + signature;
    var entryWithNoSignatures = entryV2.replace(validEnvelope, signedData);
    var rekorEntry = getV2RekorEntry(entryWithNoSignatures);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class,
            () -> {
              verifier.verifyEntry(rekorEntry);
            });
    Assertions.assertEquals("Could not parse checkpoint from envelope", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2_invalidCheckpoint_excessiveSignatures() throws Exception {
    String signedData =
        "log2025-alpha1.rekor.sigstage.dev\\n744\\nesdDSd9WE37oIvN7WDlJVKtt/QajruODJO7PVEwwTXs=\\n\\n";
    String signature =
        "— log2025-alpha1.rekor.sigstage.dev 8w1amdUe0s4o19zD+N8ffKDR3+mDCYIBCOX+O8gqThpWp6Rq/07hW+UpMbOdY2i6skEjvY71RebKMx2jt+Hq9JRpJAs=\\n";
    String validEnvelope = signedData + signature;

    var excessiveEnvelopeBuilder = new StringBuilder(signedData);
    // This constant is defined in RekorVerifier.
    final int MAX_CHECKPOINT_SIGNATURES = 20;
    for (int i = 0; i < MAX_CHECKPOINT_SIGNATURES + 1; i++) {
      excessiveEnvelopeBuilder.append(signature);
    }
    String excessiveEnvelope = excessiveEnvelopeBuilder.toString();

    var entryWithExcessiveSignatures = entryV2.replace(validEnvelope, excessiveEnvelope);

    var rekorEntry = getV2RekorEntry(entryWithExcessiveSignatures);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class,
            () -> {
              verifier.verifyEntry(rekorEntry);
            });
    assertTrue(
        thrown.getMessage().startsWith("Checkpoint contains an excessive number of signatures"));
  }

  @Test
  public void verifyEntry_v2_invalidCheckpoint_invalidSignature() throws Exception {
    var entryWithInvalidCheckpoint = entryV2.replace("+Hq9J", "+Hq9K");
    var rekorEntry = getV2RekorEntry(entryWithInvalidCheckpoint);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class,
            () -> {
              verifier.verifyEntry(rekorEntry);
            });
    Assertions.assertEquals("Checkpoint signature was invalid", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2_invalidCheckpoint_treeSizeMismatch() throws Exception {
    var entryWithMismatchedCheckpointTreeSize =
        entryV2.replace(
            "log2025-alpha1.rekor.sigstage.dev\\n744\\n",
            "log2025-alpha1.rekor.sigstage.dev\\n745\\n");
    var rekorEntry = getV2RekorEntry(entryWithMismatchedCheckpointTreeSize);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals(
        "Checkpoint tree size does not match tree size provided in inclusion proof",
        thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_nonHexLogId() throws Exception {
    var entryWithNonHexLogId =
        entryV1.replace(
            "\"logID\": \"d32f30a3c32d639c2b762205a21c7bb07788e68283a4ae6f42118723a1bea496\"",
            "\"logID\": \"not_hex_string!\"");
    var rekorEntry = getV1RekorEntry(entryWithNonHexLogId);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals("Log entry (logid) is not a valid hex string.", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_invalidBase64Set() throws Exception {
    var rekorEntry = getV1RekorEntry(entryV1);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var verification =
        ImmutableVerification.builder()
            .from(rekorEntry.getVerification())
            .signedEntryTimestamp("not_base64!")
            .build();
    var entryWithInvalidSet =
        ImmutableRekorEntry.builder().from(rekorEntry).verification(verification).build();

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(entryWithInvalidSet));
    Assertions.assertEquals("Entry SET is not valid base64", thrown.getMessage());
    Assertions.assertInstanceOf(IllegalArgumentException.class, thrown.getCause());
  }

  @Test
  public void verifyEntry_v1_invalidInclusionProof_hashesNotHex() throws Exception {
    var invalidHashesEntry =
        entryV1.replace(
            "\"810320ec3029914695826d60133c67021f66ee0cfb09a6f79eb267ed9f55de2c\"",
            "\"not_hex_hash!\"");
    var rekorEntry = getV1RekorEntry(invalidHashesEntry);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals("Inclusion proof contains invalid hex strings", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_invalidCheckpoint_rootHashNotBase64() throws Exception {
    String signedData =
        "rekor.sigstage.dev - 108574341321668964\\n14358\\n7/pPpFdfcoKQFqZOWERBID3lMyEvlHDWOlbRmS5zRl0=\\n\\n";
    String invalidSignedData =
        "rekor.sigstage.dev - 108574341321668964\\n14358\\nnot_base64!\\n\\n";
    var entryWithInvalidCheckpointRoot = entryV1.replace(signedData, invalidSignedData);
    var rekorEntry = getV1RekorEntry(entryWithInvalidCheckpointRoot);
    var verifier = RekorVerifier.newRekorVerifier(trustRoot);

    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(rekorEntry));
    Assertions.assertEquals("Checkpoint root hash is not valid base64", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_ecdsaP384() throws Exception {
    var fixture =
        createSyntheticTlogFixture(
            "secp384r1", "PKIX_ECDSA_P384_SHA_384", true, "SHA384withECDSA", "SHA384withECDSA");
    var verifier = RekorVerifier.newRekorVerifier(List.of(fixture.tlog));
    verifier.verifyEntry(fixture.entry);
  }

  @Test
  public void verifyEntry_v1_ecdsaP384_setSignedWithSha256Fails() throws Exception {
    var fixture =
        createSyntheticTlogFixture(
            "secp384r1", "PKIX_ECDSA_P384_SHA_384", true, "SHA256withECDSA", "SHA384withECDSA");
    var verifier = RekorVerifier.newRekorVerifier(List.of(fixture.tlog));
    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(fixture.entry));
    Assertions.assertEquals("Entry SET was not valid", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v1_ecdsaP384_checkpointSignedWithSha256Fails() throws Exception {
    var fixture =
        createSyntheticTlogFixture(
            "secp384r1", "PKIX_ECDSA_P384_SHA_384", true, "SHA384withECDSA", "SHA256withECDSA");
    var verifier = RekorVerifier.newRekorVerifier(List.of(fixture.tlog));
    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(fixture.entry));
    Assertions.assertEquals("Checkpoint signature was invalid", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2_ecdsaP384() throws Exception {
    var fixture =
        createSyntheticTlogFixture(
            "secp384r1", "PKIX_ECDSA_P384_SHA_384", false, null, "SHA384withECDSA");
    var verifier = RekorVerifier.newRekorVerifier(List.of(fixture.tlog));
    verifier.verifyEntry(fixture.entry);
  }

  @Test
  public void verifyEntry_v2_ecdsaP384_checkpointSignedWithSha256Fails() throws Exception {
    var fixture =
        createSyntheticTlogFixture(
            "secp384r1", "PKIX_ECDSA_P384_SHA_384", false, null, "SHA256withECDSA");
    var verifier = RekorVerifier.newRekorVerifier(List.of(fixture.tlog));
    var thrown =
        Assertions.assertThrows(
            RekorVerificationException.class, () -> verifier.verifyEntry(fixture.entry));
    Assertions.assertEquals("Checkpoint signature was invalid", thrown.getMessage());
  }

  @Test
  public void verifyEntry_v2_ecdsaP521() throws Exception {
    var fixture =
        createSyntheticTlogFixture(
            "secp521r1", "PKIX_ECDSA_P521_SHA_512", false, null, "SHA512withECDSA");
    var verifier = RekorVerifier.newRekorVerifier(List.of(fixture.tlog));
    verifier.verifyEntry(fixture.entry);
  }

  private static final class SyntheticTlogFixture {
    final TransparencyLog tlog;
    final RekorEntry entry;

    SyntheticTlogFixture(TransparencyLog tlog, RekorEntry entry) {
      this.tlog = tlog;
      this.entry = entry;
    }
  }

  private static SyntheticTlogFixture createSyntheticTlogFixture(
      String curveName,
      String keyDetails,
      boolean includeSet,
      String setSigAlgorithm,
      String checkpointSigAlgorithm)
      throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec(curveName));
    KeyPair kp = kpg.generateKeyPair();

    byte[] spkiBytes = kp.getPublic().getEncoded();
    byte[] logIdBytes = Hashing.sha256().hashBytes(spkiBytes).asBytes();
    byte[] keyHint = Arrays.copyOfRange(logIdBytes, 0, 4);
    String host = "rekor-" + curveName + ".example.com";
    long integratedTime = 1_750_000_000L;

    TransparencyLog tlog =
        ImmutableTransparencyLog.builder()
            .baseUrl(URI.create("https://" + host))
            .hashAlgorithm("SHA2_256")
            .logId(ImmutableLogId.builder().keyId(logIdBytes).build())
            .publicKey(
                ImmutablePublicKey.builder()
                    .rawBytes(spkiBytes)
                    .keyDetails(keyDetails)
                    .validFor(
                        ImmutableValidFor.builder()
                            .start(Instant.ofEpochSecond(integratedTime - 3600))
                            .build())
                    .build())
            .build();

    byte[] bodyBytes =
        (includeSet
                ? "{\"apiVersion\":\"0.0.1\",\"kind\":\"hashedrekord\",\"spec\":{}}"
                : "{\"apiVersion\":\"0.0.2\",\"kind\":\"hashedrekord\",\"spec\":{}}")
            .getBytes(StandardCharsets.UTF_8);
    String bodyB64 = Base64.getEncoder().encodeToString(bodyBytes);
    byte[] rootHash =
        Hashing.sha256().newHasher().putByte((byte) 0x00).putBytes(bodyBytes).hash().asBytes();

    String header = host + "\n1\n" + Base64.getEncoder().encodeToString(rootHash) + "\n";
    byte[] checkpointSig =
        sign(kp, checkpointSigAlgorithm, header.getBytes(StandardCharsets.UTF_8));
    String checkpoint =
        header
            + "\n\u2014 "
            + host
            + " "
            + Base64.getEncoder().encodeToString(Bytes.concat(keyHint, checkpointSig))
            + "\n";

    var inclusionProof =
        ImmutableInclusionProof.builder()
            .logIndex(0L)
            .treeSize(1L)
            .rootHash(Hex.toHexString(rootHash))
            .checkpoint(checkpoint)
            .build();

    var baseEntry =
        ImmutableRekorEntry.builder()
            .body(bodyB64)
            .integratedTime(includeSet ? integratedTime : 0L)
            .logID(Hex.toHexString(logIdBytes))
            .logIndex(0L)
            .verification(ImmutableVerification.builder().inclusionProof(inclusionProof).build())
            .build();

    RekorEntry entry = baseEntry;
    if (includeSet) {
      byte[] setSig = sign(kp, setSigAlgorithm, baseEntry.getSignableContent());
      entry =
          ImmutableRekorEntry.builder()
              .from(baseEntry)
              .verification(
                  ImmutableVerification.builder()
                      .inclusionProof(inclusionProof)
                      .signedEntryTimestamp(Base64.getEncoder().encodeToString(setSig))
                      .build())
              .build();
    }
    return new SyntheticTlogFixture(tlog, entry);
  }

  private static byte[] sign(KeyPair kp, String algorithm, byte[] data) throws Exception {
    Signature sig = Signature.getInstance(algorithm);
    sig.initSign(kp.getPrivate());
    sig.update(data);
    return sig.sign();
  }

  private RekorEntry getV2RekorEntry(String json)
      throws InvalidProtocolBufferException, RekorParseException {
    var transparencyLogEntryBuilder = TransparencyLogEntry.newBuilder();
    ProtoJson.parser().merge(json, transparencyLogEntryBuilder);
    return ProtoMutators.toRekorEntry(transparencyLogEntryBuilder.build());
  }

  private RekorEntry getV1RekorEntry(String json) throws Exception {
    return dev.sigstore.rekor.client.RekorResponse.newRekorResponse(
            new java.net.URI("https://not.used"), json)
        .getEntry();
  }
}
