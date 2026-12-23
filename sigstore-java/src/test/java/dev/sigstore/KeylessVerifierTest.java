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
package dev.sigstore;

import com.google.common.collect.ImmutableList;
import com.google.common.hash.Hashing;
import com.google.common.io.BaseEncoding;
import com.google.common.io.Resources;
import com.google.common.primitives.Bytes;
import com.google.gson.JsonParser;
import com.google.protobuf.ByteString;
import com.google.protobuf.util.JsonFormat;
import dev.sigstore.VerificationOptions.CTLogOptions;
import dev.sigstore.VerificationOptions.CertificateMatcher;
import dev.sigstore.VerificationOptions.TLogOptions;
import dev.sigstore.bundle.Bundle;
import dev.sigstore.bundle.ImmutableBundle;
import dev.sigstore.bundle.ImmutableDsseEnvelope;
import dev.sigstore.bundle.ImmutableMessageDigest;
import dev.sigstore.bundle.ImmutableMessageSignature;
import dev.sigstore.bundle.ImmutableSignature;
import dev.sigstore.bundle.ImmutableTimestamp;
import dev.sigstore.dsse.InTotoPayload;
import dev.sigstore.encryption.certificates.Certificates;
import dev.sigstore.encryption.signers.Signers;
import dev.sigstore.proto.common.v1.HashAlgorithm;
import dev.sigstore.proto.common.v1.HashOutput;
import dev.sigstore.proto.common.v1.PublicKeyDetails;
import dev.sigstore.proto.rekor.v2.HashedRekordLogEntryV002;
import dev.sigstore.proto.rekor.v2.Verifier;
import dev.sigstore.rekor.client.HashedRekordRequest;
import dev.sigstore.rekor.client.ImmutableInclusionProof;
import dev.sigstore.rekor.client.ImmutableRekorEntry;
import dev.sigstore.rekor.client.ImmutableVerification;
import dev.sigstore.rekor.client.RekorTypeException;
import dev.sigstore.rekor.client.RekorVerificationException;
import dev.sigstore.strings.StringMatcher;
import dev.sigstore.testing.CertGenerator;
import dev.sigstore.timestamp.client.ImmutableTimestampResponse;
import dev.sigstore.trustroot.ImmutableCertificateAuthority;
import dev.sigstore.trustroot.ImmutableLogId;
import dev.sigstore.trustroot.ImmutablePublicKey;
import dev.sigstore.trustroot.ImmutableSigstoreTrustedRoot;
import dev.sigstore.trustroot.ImmutableSubject;
import dev.sigstore.trustroot.ImmutableTransparencyLog;
import dev.sigstore.trustroot.ImmutableValidFor;
import dev.sigstore.trustroot.SigstoreTrustedRoot;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.encoders.Hex;
import org.hamcrest.CoreMatchers;
import org.hamcrest.MatcherAssert;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

public class KeylessVerifierTest {

  private static KeylessVerifier publicVerifier;
  private static KeylessVerifier stagingVerifier;

  @BeforeAll
  public static void setupVerifiers() throws Exception {
    publicVerifier = KeylessVerifier.builder().sigstorePublicDefaults().build();
    stagingVerifier = KeylessVerifier.builder().sigstoreStagingDefaults().build();
  }

  @Test
  public void testVerify_noDigestInBundle_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle-no-digest.sigstore"),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    publicVerifier.verify(
        Path.of(artifact), Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());
  }

  @Test
  public void testVerify_mismatchedSet_rekorV1() throws Exception {
    // a bundle file where the SET is replaced with a valid SET for another artifact
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/bundle-with-mismatched-set.sigstore"),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    var verifier = publicVerifier;

    var thrown =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertTrue(
        thrown.getMessage().equals("Transparency log entry could not be verified"));
    Assertions.assertTrue(thrown.getCause() instanceof RekorVerificationException);
    Assertions.assertTrue(thrown.getCause().getMessage().equals("Entry SET was not valid"));
  }

  @Test
  public void testVerify_emptySet_rekorV1() throws Exception {
    var baseBundle =
        Bundle.from(
            new StringReader(
                Resources.toString(
                    Resources.getResource(
                        "dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore"),
                    StandardCharsets.UTF_8)));
    var baseEntry = baseBundle.getEntries().get(0);
    var entryWithEmptySet =
        ImmutableRekorEntry.builder()
            .from(baseEntry)
            .integratedTime(1L)
            .verification(
                ImmutableVerification.builder()
                    .from(baseEntry.getVerification())
                    .signedEntryTimestamp("")
                    .build())
            .build();
    var bundle =
        ImmutableBundle.builder().from(baseBundle).entries(List.of(entryWithEmptySet)).build();
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    // Empty SET must be ignored rather than trusting the unauthenticated integratedTime(1L);
    // verification still succeeds via the RFC 3161 timestamp.
    Assertions.assertDoesNotThrow(
        () -> stagingVerifier.verify(Path.of(artifact), bundle, VerificationOptions.empty()));
  }

  @Test
  public void testVerify_mismatchedArtifactHash_rekorV1() throws Exception {
    // a bundle file that uses the tlog entry from another artifact signed with the same
    // certificate. The Bundle is fully valid except that the artifact hash doesn't match
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/bundle-with-wrong-tlog-entry.sigstore"),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    var verifier = publicVerifier;

    var thrown =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertTrue(
        thrown
            .getMessage()
            .equals("Provided verification materials are inconsistent with log entry"));
  }

  @Test
  public void testVerify_mismatchedArtifactHash_rekorV2() throws Exception {
    String originalDigestB64 = "oM/HEnHW4njlfNMy/5V8P3BD/do1TEy7GQow1W76Ab8=";
    String badDigestB64 = "vJJGvv+yDcttb1uHjdvLVmnqDFTtvi/v/3Pvz4Lso0M=";

    var thrown =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore",
            "dev/sigstore/trustroot/staging_trusted_root.json",
            body -> body.replace(originalDigestB64, badDigestB64));
    Assertions.assertEquals(
        "Artifact digest does not match digest in log entry spec", thrown.getMessage());
  }

  @Test
  public void testVerify_unsupportedDigestAlgorithm_rekorV2() throws Exception {
    var ex =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore",
            "dev/sigstore/trustroot/staging_trusted_root.json",
            body -> {
              var root = JsonParser.parseString(body).getAsJsonObject();
              root.getAsJsonObject("spec")
                  .getAsJsonObject("hashedRekordV002")
                  .getAsJsonObject("data")
                  .addProperty("algorithm", "SHA1");
              return root.toString();
            });
    MatcherAssert.assertThat(
        ex.getMessage(), CoreMatchers.startsWith("Unsupported digest algorithm in log entry"));
  }

  @Test
  public void testVerify_mismatchedSignature_rekorV2() throws Exception {
    String badSignatureB64 =
        "MEUCIQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACIgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    var thrown =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore",
            "dev/sigstore/trustroot/staging_trusted_root.json",
            body -> {
              var root = JsonParser.parseString(body).getAsJsonObject();
              root.getAsJsonObject("spec")
                  .getAsJsonObject("hashedRekordV002")
                  .getAsJsonObject("signature")
                  .addProperty("content", badSignatureB64);
              return root.toString();
            });
    Assertions.assertEquals(
        "Signature does not match signature in log entry spec", thrown.getMessage());
  }

  @Test
  public void testVerify_mismatchedCertificate_rekorV2() throws Exception {
    String badCertB64 =
        "MIICAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    var thrown =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore",
            "dev/sigstore/trustroot/staging_trusted_root.json",
            body -> {
              var root = JsonParser.parseString(body).getAsJsonObject();
              root.getAsJsonObject("spec")
                  .getAsJsonObject("hashedRekordV002")
                  .getAsJsonObject("signature")
                  .getAsJsonObject("verifier")
                  .getAsJsonObject("x509Certificate")
                  .addProperty("rawBytes", badCertB64);
              return root.toString();
            });
    Assertions.assertEquals(
        "Could not parse hashedrekord from log entry body", thrown.getMessage());
    Assertions.assertTrue(thrown.getCause() instanceof RekorTypeException);
    Assertions.assertEquals("Could not parse hashedrekord:0.0.2", thrown.getCause().getMessage());
  }

  @Test
  public void testVerify_badCheckpointSignature_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/bundle-with-bad-checkpoint-signature.sigstore"),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    var verifier = publicVerifier;

    var thrown =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertTrue(
        thrown.getMessage().equals("Transparency log entry could not be verified"));
    Assertions.assertTrue(thrown.getCause() instanceof RekorVerificationException);
    Assertions.assertTrue(
        thrown.getCause().getMessage().equals("Checkpoint signature was invalid"));
  }

  @Test
  public void testVerify_canVerifyV01Bundle_rekorV1() throws Exception {
    // note that this v1 bundle contains an inclusion proof
    verifyBundle(
        "dev/sigstore/samples/bundles/artifact.txt",
        "dev/sigstore/samples/bundles/bundle.v1.sigstore");
  }

  @Test
  public void testVerify_canVerifyV02Bundle_rekorV1() throws Exception {
    verifyBundle(
        "dev/sigstore/samples/bundles/artifact.txt",
        "dev/sigstore/samples/bundles/bundle.v2.sigstore");
  }

  @Test
  public void testVerify_canVerifyV03Bundle_rekorV1() throws Exception {
    verifyBundle(
        "dev/sigstore/samples/bundles/artifact.txt",
        "dev/sigstore/samples/bundles/bundle.v3.sigstore");
  }

  public void verifyBundle(String artifactResourcePath, String bundleResourcePath)
      throws Exception {
    var artifact = Resources.getResource(artifactResourcePath).getPath();
    var bundleFile =
        Resources.toString(Resources.getResource(bundleResourcePath), StandardCharsets.UTF_8);

    var verifier = publicVerifier;
    verifier.verify(
        Path.of(artifact), Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());
  }

  @Test
  public void verifyWithVerificationOptions_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.sigstore"),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    var verifier = publicVerifier;
    verifier.verify(
        Path.of(artifact),
        Bundle.from(new StringReader(bundleFile)),
        VerificationOptions.builder()
            .addCertificateMatchers(
                CertificateMatcher.fulcio()
                    .subjectAlternativeName(StringMatcher.string("appu@google.com"))
                    .issuer(StringMatcher.string("https://accounts.google.com"))
                    .build())
            .build());
  }

  @Test
  public void verifyCertificateMatches_noneProvided() throws Exception {
    var verifier = publicVerifier;
    var certificate =
        (X509Certificate)
            CertGenerator.newCert(
                Signers.from(AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P256_SHA_256)
                    .getPublicKey());
    Assertions.assertDoesNotThrow(() -> verifier.checkCertificateMatchers(certificate, List.of()));
  }

  @Test
  public void verifyCertificateMatches_anyOf() throws Exception {
    var verifier = publicVerifier;
    var certificate =
        (X509Certificate)
            CertGenerator.newCert(
                Signers.from(AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P256_SHA_256)
                    .getPublicKey());
    Assertions.assertDoesNotThrow(
        () ->
            verifier.checkCertificateMatchers(
                certificate,
                ImmutableList.of(
                    CertificateMatcher.fulcio()
                        .subjectAlternativeName(StringMatcher.string("not-match"))
                        .issuer(StringMatcher.string("not-match"))
                        .build(),
                    CertificateMatcher.fulcio()
                        .subjectAlternativeName(StringMatcher.string("test@test.com"))
                        .issuer(StringMatcher.string("https://fakeaccounts.test.com"))
                        .build())));
  }

  @Test
  public void verifyCertificateMatches_noneMatch() throws Exception {
    var verifier = publicVerifier;
    var certificate =
        (X509Certificate)
            CertGenerator.newCert(
                Signers.from(AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P256_SHA_256)
                    .getPublicKey());
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.checkCertificateMatchers(
                    certificate,
                    ImmutableList.of(
                        CertificateMatcher.fulcio()
                            .subjectAlternativeName(StringMatcher.string("not-match"))
                            .issuer(StringMatcher.string("not-match"))
                            .build(),
                        CertificateMatcher.fulcio()
                            .subjectAlternativeName(StringMatcher.string("not-match-again"))
                            .issuer(StringMatcher.string("not-match-again"))
                            .build())));
    Assertions.assertEquals(
        "No provided certificate identities matched values in certificate: [{issuer:'String: not-match',san:'String: not-match'},{issuer:'String: not-match-again',san:'String: not-match-again'}]",
        ex.getMessage());
  }

  @Test
  public void testVerify_dsseBundle_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.sigstore"),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    var verifier = publicVerifier;
    verifier.verify(
        Path.of(artifact), Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());
  }

  static Stream<Arguments> badDsseProvider() {
    return Stream.of(
        Arguments.arguments("bundle.dsse.bad-signature.sigstore", "DSSE signature was not valid"),
        Arguments.arguments(
            "bundle.dsse.mismatched-envelope.sigstore",
            "Digest of DSSE payload in bundle does not match DSSE payload digest in log entry"),
        Arguments.arguments(
            "bundle.dsse.mismatched-signature.sigstore",
            "Provided DSSE signature materials are inconsistent with DSSE log entry"),
        Arguments.arguments(
            "bundle.dsse.mismatched-certificate.sigstore",
            "Certificate in DSSE log entry does not match certificate in bundle"),
        Arguments.arguments(
            "bundle.dsse.public-key-verifier.sigstore",
            "Could not parse certificate from DSSE log entry verifier"),
        Arguments.arguments(
            "bundle.dsse.rekor-v2.bad-signature.sigstore", "DSSE signature was not valid"),
        Arguments.arguments(
            "bundle.dsse.rekor-v2.mismatched-envelope.sigstore",
            "Digest of DSSE.pae in bundle does not match digest in log entry"),
        Arguments.arguments(
            "bundle.dsse.rekor-v2.mismatched-signature.sigstore",
            "Signature in DSSE envelope does not match signature in log entry"),
        Arguments.arguments(
            "bundle.dsse.rekor-v2.bad-entry-type.sigstore",
            "Unsupported entry type: 'dsse:0.0.2' for DSSE bundle"));
  }

  @ParameterizedTest
  @MethodSource("badDsseProvider")
  public void testVerify_dsseBundleInvalid_rekor(String bundleName, String expectedError)
      throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/" + bundleName),
            StandardCharsets.UTF_8);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = bundleName.contains("rekor-v2") ? stagingVerifier : publicVerifier;

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertEquals(expectedError, ex.getMessage());
  }

  @Test
  public void testVerify_dsseBundleMissingVerifier_rekorV1() throws Exception {
    var ex = verifyDsseWithVerifier(null);
    Assertions.assertEquals("DSSE log entry is missing a verifier", ex.getMessage());
  }

  @Test
  public void testVerify_dsseBundleInvalidBase64Verifier_rekorV1() throws Exception {
    var ex = verifyDsseWithVerifier("not_base64!");
    Assertions.assertEquals(
        "Could not parse certificate from DSSE log entry verifier", ex.getMessage());
    Assertions.assertInstanceOf(IllegalArgumentException.class, ex.getCause());
  }

  private static KeylessVerificationException verifyDsseWithVerifier(String verifierValue)
      throws Exception {
    return verifyWithMutatedTlogBody(
        "dev/sigstore/samples/bundles/bundle.dsse.sigstore",
        "dev/sigstore/trustroot/trusted_root.json",
        body -> {
          var root = JsonParser.parseString(body).getAsJsonObject();
          var sig =
              root.getAsJsonObject("spec").getAsJsonArray("signatures").get(0).getAsJsonObject();
          if (verifierValue == null) {
            sig.remove("verifier");
          } else {
            sig.addProperty("verifier", verifierValue);
          }
          return root.toString();
        });
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 2})
  public void testVerify_dsseBundleInvalidSignatureCount(int signatureCount) throws Exception {
    var baseBundle =
        Bundle.from(
            new StringReader(
                Resources.toString(
                    Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.sigstore"),
                    StandardCharsets.UTF_8)));
    var origEnvelope = baseBundle.getDsseEnvelope().orElseThrow();
    var signatures = Collections.nCopies(signatureCount, origEnvelope.getSignatures().get(0));
    var modifiedBundle =
        ImmutableBundle.builder()
            .from(baseBundle)
            .dsseEnvelope(
                ImmutableDsseEnvelope.builder().from(origEnvelope).signatures(signatures).build())
            .build();

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                publicVerifier.verify(
                    Path.of(artifact), modifiedBundle, VerificationOptions.empty()));
    Assertions.assertEquals(
        "DSSE envelope must have exactly 1 signature, but found: " + signatureCount,
        ex.getMessage());
  }

  @Test
  public void testVerify_dsseBundleArtifactNotInSubjects_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.sigstore"),
            StandardCharsets.UTF_8);
    var badArtifactDigest =
        Hashing.sha256().hashString("nonsense", StandardCharsets.UTF_8).asBytes();
    var verifier = publicVerifier;

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    badArtifactDigest,
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertEquals("No matching subject found in DSSE payload", ex.getMessage());
  }

  @Test
  public void testVerify_noTlogEntries_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore"),
            StandardCharsets.UTF_8);
    var baseBundle = Bundle.from(new StringReader(bundleFile));

    var testBundle = ImmutableBundle.builder().from(baseBundle).entries(List.of()).build();

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = stagingVerifier;

    // By default a transparency-log entry is required, so a bundle without one is rejected with a
    // clear error (rather than the incidental IndexOutOfBoundsException it used to raise).
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> verifier.verify(Path.of(artifact), testBundle, VerificationOptions.empty()));
    MatcherAssert.assertThat(
        ex.getMessage(), CoreMatchers.startsWith("No transparency log entry found"));
  }

  @Test
  public void testVerify_dsseWrongPayloadType_rekorV1() throws Exception {
    var bundleFile =
        Files.readString(
            Path.of(
                Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.sigstore")
                    .toURI()));

    var invalidBundleFile =
        bundleFile.replace(
            "\"payloadType\": \"application/vnd.in-toto+json\"",
            "\"payloadType\": \"application/json\"");

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = publicVerifier;

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(invalidBundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertEquals(
        "DSSE envelope must have payload type application/vnd.in-toto+json, but found"
            + " 'application/json'",
        ex.getMessage());
  }

  @Test
  public void testVerify_unsupportedRekorVersion_rekorV2() throws Exception {
    var ex =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore",
            "dev/sigstore/trustroot/staging_trusted_root.json",
            body -> body.replace("\"apiVersion\":\"0.0.2\"", "\"apiVersion\":\"0.0.3\""));
    Assertions.assertEquals("Unsupported hashedrekord version: 0.0.3", ex.getMessage());
  }

  @Test
  public void testVerify_validRfc3161Timestamp() throws Exception {
    var artifactUrl = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt");
    var artifactBytes = Resources.toByteArray(artifactUrl);
    var artifactDigest = Hashing.sha256().hashBytes(artifactBytes).asBytes();

    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore"),
            StandardCharsets.UTF_8);
    var verifier = stagingVerifier;

    Assertions.assertDoesNotThrow(
        () ->
            verifier.verify(
                artifactDigest,
                Bundle.from(new StringReader(bundleFile)),
                VerificationOptions.empty()));
  }

  @Test
  public void testVerify_invalidRfc3161Timestamp() throws Exception {
    var tsRespBytesInvalid =
        Resources.toByteArray(
            Resources.getResource(
                "dev/sigstore/samples/timestamp-response/invalid/sigstore_tsa_response_invalid.tsr"));

    var artifactUrl = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt");
    var artifactBytes = Resources.toByteArray(artifactUrl);
    var artifactDigest = Hashing.sha256().hashBytes(artifactBytes).asBytes();

    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.v3.sigstore"),
            StandardCharsets.UTF_8);

    var verifier = publicVerifier;

    var baseBundle = Bundle.from(new StringReader(bundleFile));
    var testBundle =
        ImmutableBundle.builder()
            .from(baseBundle)
            .timestamps(List.of(createTimestamp(tsRespBytesInvalid)))
            .build();
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> verifier.verify(artifactDigest, testBundle, VerificationOptions.empty()));
    MatcherAssert.assertThat(
        ex.getMessage(),
        CoreMatchers.equalTo(
            "RFC3161 timestamp verification failed: Failed to parse TimeStampResponse"));
  }

  @Test
  public void testVerify_invalidTimestampGenTime() throws Exception {
    var tsRespBytesInvalidGenTime =
        Resources.toByteArray(
            Resources.getResource(
                "dev/sigstore/samples/timestamp-response/valid/sigstore_tsa_response_with_embedded_certs.tsr"));

    var artifactResourcePath = "dev/sigstore/samples/bundles/artifact.txt";
    var artifactBytes = Resources.toByteArray(Resources.getResource(artifactResourcePath));
    var artifactDigest = Hashing.sha256().hashBytes(artifactBytes).asBytes();

    var bundleFileContent =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.v3.sigstore"),
            StandardCharsets.UTF_8);
    var verifier = publicVerifier;

    var baseBundle = Bundle.from(new StringReader(bundleFileContent));
    var testBundle =
        ImmutableBundle.builder()
            .from(baseBundle)
            .timestamps(List.of(createTimestamp(tsRespBytesInvalidGenTime)))
            .build();

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> verifier.verify(artifactDigest, testBundle, VerificationOptions.empty()));
    MatcherAssert.assertThat(
        ex.getMessage(),
        CoreMatchers.startsWith(
            "RFC3161 timestamp verification failed: Certificate was not verifiable against TSAs"));
  }

  @Test
  public void testVerify_validRfc3161Timestamp_rekorV1() throws Exception {
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore"),
            StandardCharsets.UTF_8);
    var verifier = stagingVerifier;

    Assertions.assertDoesNotThrow(
        () ->
            verifier.verify(
                Path.of(artifact),
                Bundle.from(new StringReader(bundleFile)),
                VerificationOptions.empty()));
  }

  @Test
  public void testVerify_canVerifyV03Bundle_rekorV2() throws Exception {
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore"),
            StandardCharsets.UTF_8);

    var verifier = stagingVerifier;
    verifier.verify(
        Path.of(artifact), Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());
  }

  @Test
  public void testVerify_dsseBundle_rekorV2() throws Exception {
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.rekor-v2.sigstore"),
            StandardCharsets.UTF_8);

    var verifier = publicVerifier;
    verifier.verify(
        Path.of(artifact), Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());
  }

  @Test
  public void testVerify_dsseBundleArtifactNotInSubjects_rekorV2() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.rekor-v2.sigstore"),
            StandardCharsets.UTF_8);
    var badArtifactDigest =
        Hashing.sha256().hashString("nonsense", StandardCharsets.UTF_8).asBytes();
    var verifier = publicVerifier;

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    badArtifactDigest,
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertEquals("No matching subject found in DSSE payload", ex.getMessage());
  }

  @Test
  public void testVerify_noRfc3161Timestamps_rekorV2() throws Exception {
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore"),
            StandardCharsets.UTF_8);

    var validRfc3161Timestamps =
        "\"rfc3161Timestamps\": [{\n"
            + "        \"signedTimestamp\":"
            + " \"MIIC1DADAgEAMIICywYJKoZIhvcNAQcCoIICvDCCArgCAQMxDTALBglghkgBZQMEAgEwgcIGCyqGSIb3DQEJEAEEoIGyBIGvMIGsAgEBBgkrBgEEAYO/MAIwMTANBglghkgBZQMEAgEFAAQgtF/jtMHzKroX8UjkT/BViNcIlC5Y7za/y4n5cjasXD0CFQCxAdEfFrtmTuy4mcW7QjLeeOAUXhgPMjAyNTA3MDIxODUxNTFaMAMCAQECCE0pZTAXtl1eoDKkMDAuMRUwEwYDVQQKEwxzaWdzdG9yZS5kZXYxFTATBgNVBAMTDHNpZ3N0b3JlLXRzYaAAMYIB2zCCAdcCAQEwUTA5MRUwEwYDVQQKEwxzaWdzdG9yZS5kZXYxIDAeBgNVBAMTF3NpZ3N0b3JlLXRzYS1zZWxmc2lnbmVkAhQKNaEGYdXiQXPGiZan8n3yfgN8pzALBglghkgBZQMEAgGggfwwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNTA3MDIxODUxNTFaMC8GCSqGSIb3DQEJBDEiBCCiICYObTnM098xx9niiVyPo+gxp4FTvN94z4K6gH/LgjCBjgYLKoZIhvcNAQkQAi8xfzB9MHsweQQgBvT/4Ef+s1mZtzOw16MjUBz8GOTAM2aoRdd1NudLJ0QwVTA9pDswOTEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Etc2VsZnNpZ25lZAIUCjWhBmHV4kFzxomWp/J98n4DfKcwCgYIKoZIzj0EAwIEZzBlAjB0/hfB4Hm4GO5SZYuDzCtgnNdXQkETtx/QTtILM09awUdez2kQNmCAkLtPBf8ojB8CMQDfRBy5WNohfrWNDh0o+NBR7Yj67vsUyBS1WK5nT5QatouJQ3PbtSJN3Kk8xsiVxFc=\"\n"
            + "      }]";
    var noRfc3161Timestamps = "\"rfc3161Timestamps\": []";
    var invalidBundleFile = bundleFile.replace(validRfc3161Timestamps, noRfc3161Timestamps);

    var verifier = stagingVerifier;
    var ex =
        Assertions.assertThrows(
            IllegalStateException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(invalidBundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertEquals(
        "No timestamp verification (set, timestamp) was provided", ex.getMessage());
  }

  @Test
  public void testVerify_invalidSet_validRfc3161Timestamp_rekorV1() throws Exception {
    var bundleFileWithTs =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore"),
            StandardCharsets.UTF_8);

    var invalidBundleFile =
        bundleFileWithTs.replace(
            "\"integratedTime\": \"1747928754\"", "\"integratedTime\": \"1747928000\"");

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = stagingVerifier;

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(invalidBundleFile)),
                    VerificationOptions.empty()));
    MatcherAssert.assertThat(
        ex.getMessage(), CoreMatchers.equalTo("Transparency log entry could not be verified"));
    MatcherAssert.assertThat(
        ex.getCause().getMessage(), CoreMatchers.equalTo("Entry SET was not valid"));
  }

  private Bundle.Timestamp createTimestamp(byte[] rfc3161Bytes) {
    return () -> rfc3161Bytes;
  }

  @Test
  public void testVerify_certificateExpired_rekorV1() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle-with-expired-cert.sigstore"),
            StandardCharsets.UTF_8);

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = publicVerifier;

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    Path.of(artifact),
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    Assertions.assertEquals("Signing time was after certificate expiry", ex.getMessage());
  }

  @ParameterizedTest
  @CsvSource({
    "dev/sigstore/samples/bundles/bundle.sigstore, dev/sigstore/trustroot/trusted_root.json",
    "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore,"
        + " dev/sigstore/trustroot/staging_trusted_root.json"
  })
  public void testVerify_certificateAuthorityRetiredBeforeSigningTime(
      String bundleResource, String trustedRootResource) throws Exception {
    var bundle =
        Bundle.from(
            new StringReader(
                Resources.toString(Resources.getResource(bundleResource), StandardCharsets.UTF_8)));
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    // Retire CAs valid at leaf notBefore (1s before the verified signing time), so the leaf's own
    // notBefore falls inside validFor while the verified signing time falls outside it.
    var notBefore = Certificates.getLeaf(bundle.getCertPath()).getNotBefore().toInstant();
    SigstoreTrustedRoot baseRoot;
    try (var in = Resources.getResource(trustedRootResource).openStream()) {
      baseRoot = SigstoreTrustedRoot.from(in);
    }
    var retiredRoot = constrainCAsValidFor(baseRoot, notBefore, vf -> vf.end(notBefore));
    var verifier = KeylessVerifier.builder().trustedRootProvider(() -> retiredRoot).build();

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> verifier.verify(Path.of(artifact), bundle, VerificationOptions.empty()));
    Assertions.assertEquals(
        "Fulcio certificate was not valid: No valid Certificate Authorities found when validating"
            + " certificate",
        ex.getMessage());
  }

  @Test
  public void testVerify_multipleSigningTimes_allMustFallWithinCaValidity() throws Exception {
    var baseBundle =
        Bundle.from(
            new StringReader(
                Resources.toString(
                    Resources.getResource(
                        "dev/sigstore/samples/bundles/bundle-with-timestamp.sigstore"),
                    StandardCharsets.UTF_8)));
    var baseEntry = baseBundle.getEntries().get(0);
    var tsaTime =
        ImmutableTimestampResponse.builder()
            .encoded(baseBundle.getTimestamps().get(0).getRfc3161Timestamp())
            .build()
            .getGenTime()
            .toInstant();
    var cutoff = tsaTime.plusSeconds(1);
    long setEpochSeconds = tsaTime.plusSeconds(2).getEpochSecond();
    byte[] bodyBytes = Base64.getDecoder().decode(baseEntry.getBody());

    SigstoreTrustedRoot baseRoot;
    try (var in =
        Resources.getResource("dev/sigstore/trustroot/staging_trusted_root.json").openStream()) {
      baseRoot = SigstoreTrustedRoot.from(in);
    }
    var resigned = resignTlogEntry(baseBundle, baseRoot, bodyBytes, setEpochSeconds);
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    // Baseline: both distinct verified timestamps (SET = tsaTime+2s, TSA = tsaTime) pass.
    var unretiredVerifier =
        KeylessVerifier.builder().trustedRootProvider(() -> resigned.trustedRoot()).build();
    Assertions.assertDoesNotThrow(
        () ->
            unretiredVerifier.verify(
                Path.of(artifact), resigned.bundle(), VerificationOptions.empty()));

    // Split TSA (tsaTime) and SET (tsaTime+2s) at cutoff = tsaTime+1s in both directions so one
    // verified timestamp is strictly inside CA validFor and the other is strictly outside.
    for (var constrainedRoot :
        List.of(
            constrainCAsValidFor(resigned.trustedRoot(), cutoff, vf -> vf.end(cutoff)),
            constrainCAsValidFor(resigned.trustedRoot(), cutoff, vf -> vf.start(cutoff)))) {
      var verifier = KeylessVerifier.builder().trustedRootProvider(() -> constrainedRoot).build();
      var ex =
          Assertions.assertThrows(
              KeylessVerificationException.class,
              () ->
                  verifier.verify(
                      Path.of(artifact), resigned.bundle(), VerificationOptions.empty()));
      Assertions.assertEquals(
          "Fulcio certificate was not valid: No valid Certificate Authorities found when validating"
              + " certificate",
          ex.getMessage());
    }
  }

  private static SigstoreTrustedRoot constrainCAsValidFor(
      SigstoreTrustedRoot baseRoot, Instant target, Consumer<ImmutableValidFor.Builder> adjuster) {
    var updatedCAs =
        baseRoot.getCAs().stream()
            .map(
                ca -> {
                  if (!ca.getValidFor().contains(target)) {
                    return ca;
                  }
                  var validFor = ImmutableValidFor.builder().from(ca.getValidFor());
                  adjuster.accept(validFor);
                  return ImmutableCertificateAuthority.builder()
                      .from(ca)
                      .validFor(validFor.build())
                      .build();
                })
            .collect(Collectors.toList());
    return ImmutableSigstoreTrustedRoot.builder().from(baseRoot).cAs(updatedCAs).build();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "ECDSA_P256_SHA_256",
        "ECDSA_P384_SHA_384",
        "ECDSA_P521_SHA_512",
        "RSA_PKCS1V15_2048_SHA256",
        "RSA_PKCS1V15_3072_SHA256",
        "RSA_PKCS1V15_4096_SHA256"
      })
  public void testVerify_algorithmRegistry(String keyAlgorithm) throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/PKIX_" + keyAlgorithm + ".sigstore.json"),
            StandardCharsets.UTF_8);

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = publicVerifier;
    verifier.verify(
        Path.of(artifact), Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());
  }

  @Test
  public void testVerify_wrongArtifactHashAlgorithm() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/PKIX_ECDSA_P256_SHA_256.sigstore.json"),
            StandardCharsets.UTF_8);

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var verifier = publicVerifier;

    var sha512 = Hashing.sha512().hashBytes(Files.readAllBytes(Path.of(artifact))).asBytes();

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                verifier.verify(
                    sha512,
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    MatcherAssert.assertThat(
        ex.getMessage(),
        CoreMatchers.startsWith(
            "Provided artifact digest does not match digest used for verification"));
  }

  @Test
  public void testVerify_ecdsaP384_bySha384Digest() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/PKIX_ECDSA_P384_SHA_384.sigstore.json"),
            StandardCharsets.UTF_8);
    var artifactBytes =
        Resources.toByteArray(Resources.getResource("dev/sigstore/samples/bundles/artifact.txt"));
    var sha384Digest = Hashing.sha384().hashBytes(artifactBytes).asBytes();

    publicVerifier.verify(
        sha384Digest, Bundle.from(new StringReader(bundleFile)), VerificationOptions.empty());

    // Passing a SHA-256 digest for a SHA-384 bundle must fail.
    var sha256Digest = Hashing.sha256().hashBytes(artifactBytes).asBytes();
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                publicVerifier.verify(
                    sha256Digest,
                    Bundle.from(new StringReader(bundleFile)),
                    VerificationOptions.empty()));
    MatcherAssert.assertThat(
        ex.getMessage(),
        CoreMatchers.startsWith(
            "Provided artifact digest does not match digest used for verification"));
  }

  @Test
  public void testVerify_ecdsaP384_noMessageDigestInBundle() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/PKIX_ECDSA_P384_SHA_384.sigstore.json"),
            StandardCharsets.UTF_8);
    var baseBundle = Bundle.from(new StringReader(bundleFile));
    var bundleWithoutDigest =
        ImmutableBundle.builder()
            .from(baseBundle)
            .messageSignature(
                ImmutableMessageSignature.builder()
                    .signature(baseBundle.getMessageSignature().orElseThrow().getSignature())
                    .build())
            .build();

    var artifactBytes =
        Resources.toByteArray(Resources.getResource("dev/sigstore/samples/bundles/artifact.txt"));
    var sha384Digest = Hashing.sha384().hashBytes(artifactBytes).asBytes();
    publicVerifier.verify(sha384Digest, bundleWithoutDigest, VerificationOptions.empty());

    var sha256Digest = Hashing.sha256().hashBytes(artifactBytes).asBytes();
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                publicVerifier.verify(
                    sha256Digest, bundleWithoutDigest, VerificationOptions.empty()));
    Assertions.assertEquals(
        "Signature could not be processed: Artifact digest must be 48 bytes", ex.getMessage());
  }

  @Test
  public void testVerify_messageDigestAlgorithmMismatch() throws Exception {
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/PKIX_ECDSA_P384_SHA_384.sigstore.json"),
            StandardCharsets.UTF_8);
    var baseBundle = Bundle.from(new StringReader(bundleFile));
    var origSig = baseBundle.getMessageSignature().orElseThrow();
    var mismatchedBundle =
        ImmutableBundle.builder()
            .from(baseBundle)
            .messageSignature(
                ImmutableMessageSignature.builder()
                    .signature(origSig.getSignature())
                    .messageDigest(
                        ImmutableMessageDigest.builder()
                            .hashAlgorithm(AlgorithmRegistry.HashAlgorithm.SHA2_256)
                            .digest(origSig.getMessageDigest().orElseThrow().getDigest())
                            .build())
                    .build())
            .build();

    var artifactBytes =
        Resources.toByteArray(Resources.getResource("dev/sigstore/samples/bundles/artifact.txt"));
    var sha384Digest = Hashing.sha384().hashBytes(artifactBytes).asBytes();
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                publicVerifier.verify(sha384Digest, mismatchedBundle, VerificationOptions.empty()));
    Assertions.assertEquals(
        "Bundle message digest algorithm (SHA256) does not match expected hash algorithm (SHA384)",
        ex.getMessage());
  }

  @Test
  @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  public void testVerify_messageDigestAlgorithmMismatch_doesNotReadArtifact(@TempDir Path tempDir)
      throws Exception {
    Path fifo = createFifo(tempDir.resolve("unread.fifo"));
    var bundleFile =
        Resources.toString(
            Resources.getResource(
                "dev/sigstore/samples/bundles/PKIX_ECDSA_P384_SHA_384.sigstore.json"),
            StandardCharsets.UTF_8);
    var baseBundle = Bundle.from(new StringReader(bundleFile));
    var origSig = baseBundle.getMessageSignature().orElseThrow();
    var mismatchedBundle =
        ImmutableBundle.builder()
            .from(baseBundle)
            .messageSignature(
                ImmutableMessageSignature.builder()
                    .signature(origSig.getSignature())
                    .messageDigest(
                        ImmutableMessageDigest.builder()
                            .hashAlgorithm(AlgorithmRegistry.HashAlgorithm.SHA2_256)
                            .digest(origSig.getMessageDigest().orElseThrow().getDigest())
                            .build())
                    .build())
            .build();

    // Opening a FIFO with no writer blocks indefinitely, so returning this error proves the
    // messageDigest algorithm mismatch is rejected before opening/hashing the artifact.
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> publicVerifier.verify(fifo, mismatchedBundle, VerificationOptions.empty()));
    Assertions.assertEquals(
        "Bundle message digest algorithm (SHA256) does not match expected hash algorithm (SHA384)",
        ex.getMessage());
  }

  @Test
  public void testVerify_rekorV2_logEntryDigestAlgorithmMismatch() throws Exception {
    var ex =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle-with-rekor-v2-entry.sigstore",
            "dev/sigstore/trustroot/staging_trusted_root.json",
            body -> {
              var root = JsonParser.parseString(body).getAsJsonObject();
              root.getAsJsonObject("spec")
                  .getAsJsonObject("hashedRekordV002")
                  .getAsJsonObject("data")
                  .addProperty("algorithm", "SHA2_384");
              return root.toString();
            });
    Assertions.assertEquals(
        "Digest algorithm in log entry (SHA384) does not match expected hash algorithm (SHA256)",
        ex.getMessage());
  }

  @Test
  public void testVerify_dsseRekorV2_logEntryDigestAlgorithmMismatch() throws Exception {
    var ex =
        verifyWithMutatedTlogBody(
            "dev/sigstore/samples/bundles/bundle.dsse.rekor-v2.sigstore",
            "dev/sigstore/trustroot/trusted_root.json",
            body -> {
              var root = JsonParser.parseString(body).getAsJsonObject();
              root.getAsJsonObject("spec")
                  .getAsJsonObject("hashedRekordV002")
                  .getAsJsonObject("data")
                  .addProperty("algorithm", "SHA2_384");
              return root.toString();
            });
    Assertions.assertEquals(
        "Digest algorithm in log entry (SHA384) does not match expected hash algorithm (SHA256)",
        ex.getMessage());
  }

  private record ResignedTlogBundle(Bundle bundle, SigstoreTrustedRoot trustedRoot) {}

  /**
   * Re-signs a bundle's transparency-log entry (1-leaf Merkle tree + checkpoint, plus SET if
   * present) with the given body bytes and integratedTime under an ephemeral tlog key on the
   * trusted root.
   */
  private static ResignedTlogBundle resignTlogEntry(
      Bundle baseBundle, SigstoreTrustedRoot baseRoot, byte[] bodyBytes, long integratedTime)
      throws Exception {
    var baseEntry = baseBundle.getEntries().get(0);
    var tlogSigner = Signers.from(AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P256_SHA_256);
    byte[] spki = tlogSigner.getPublicKey().getEncoded();
    byte[] keyId = Hashing.sha256().hashBytes(spki).asBytes();
    byte[] leafHash =
        Hashing.sha256().newHasher().putByte((byte) 0x00).putBytes(bodyBytes).hash().asBytes();

    String origin = "rekor.test";
    String signedHeader = origin + "\n1\n" + Base64.getEncoder().encodeToString(leafHash) + "\n";
    byte[] checkpointSig = tlogSigner.sign(signedHeader.getBytes(StandardCharsets.UTF_8));
    String checkpoint =
        signedHeader
            + "\n\u2014 "
            + origin
            + " "
            + Base64.getEncoder()
                .encodeToString(Bytes.concat(Arrays.copyOfRange(keyId, 0, 4), checkpointSig))
            + "\n";

    var inclusionProof =
        ImmutableInclusionProof.builder()
            .logIndex(0L)
            .treeSize(1L)
            .rootHash(Hex.toHexString(leafHash))
            .checkpoint(checkpoint)
            .build();
    var entry =
        ImmutableRekorEntry.builder()
            .from(baseEntry)
            .logID(Hex.toHexString(keyId))
            .logIndex(0L)
            .integratedTime(integratedTime)
            .body(Base64.getEncoder().encodeToString(bodyBytes))
            .verification(ImmutableVerification.builder().inclusionProof(inclusionProof).build())
            .build();
    var baseSet = baseEntry.getVerification().getSignedEntryTimestamp();
    if (baseSet != null && !baseSet.isEmpty()) {
      byte[] setSig = tlogSigner.sign(entry.getSignableContent());
      entry =
          ImmutableRekorEntry.builder()
              .from(entry)
              .verification(
                  ImmutableVerification.builder()
                      .inclusionProof(inclusionProof)
                      .signedEntryTimestamp(Base64.getEncoder().encodeToString(setSig))
                      .build())
              .build();
    }

    var testTlog =
        ImmutableTransparencyLog.builder()
            .baseUrl(URI.create("https://" + origin))
            .hashAlgorithm("SHA2_256")
            .logId(ImmutableLogId.builder().keyId(keyId).build())
            .publicKey(
                ImmutablePublicKey.builder()
                    .rawBytes(spki)
                    .keyDetails("PKIX_ECDSA_P256_SHA_256")
                    .validFor(ImmutableValidFor.builder().start(Instant.EPOCH).build())
                    .build())
            .build();
    var trustedRoot =
        ImmutableSigstoreTrustedRoot.builder().from(baseRoot).tLogs(List.of(testTlog)).build();
    var bundle = ImmutableBundle.builder().from(baseBundle).entries(List.of(entry)).build();
    return new ResignedTlogBundle(bundle, trustedRoot);
  }

  /**
   * Mutates a bundle's transparency-log body and re-signs a 1-leaf Merkle tree + checkpoint (and
   * SET if present) under an ephemeral tlog key on the trusted root so {@link
   * dev.sigstore.rekor.client.RekorVerifier} passes and verification reaches body-consistency
   * checks.
   */
  private static KeylessVerificationException verifyWithMutatedTlogBody(
      String bundleResource, String trustedRootResource, Function<String, String> bodyMutator)
      throws Exception {
    var baseBundle =
        Bundle.from(
            new StringReader(
                Resources.toString(Resources.getResource(bundleResource), StandardCharsets.UTF_8)));
    var baseEntry = baseBundle.getEntries().get(0);
    var decodedBody =
        new String(Base64.getDecoder().decode(baseEntry.getBody()), StandardCharsets.UTF_8);
    byte[] modifiedBody = bodyMutator.apply(decodedBody).getBytes(StandardCharsets.UTF_8);

    SigstoreTrustedRoot baseRoot;
    try (var in = Resources.getResource(trustedRootResource).openStream()) {
      baseRoot = SigstoreTrustedRoot.from(in);
    }
    var resigned =
        resignTlogEntry(baseBundle, baseRoot, modifiedBody, baseEntry.getIntegratedTime());
    var verifier =
        KeylessVerifier.builder().trustedRootProvider(() -> resigned.trustedRoot()).build();
    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();

    return Assertions.assertThrows(
        KeylessVerificationException.class,
        () -> verifier.verify(Path.of(artifact), resigned.bundle(), VerificationOptions.empty()));
  }

  @Test
  public void testVerify_dsse_subjectDigestWrongLengthRejected() throws Exception {
    var originalBundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.dsse.rekor-v2.sigstore"),
            StandardCharsets.UTF_8);
    var baseBundle = Bundle.from(new StringReader(originalBundleFile));
    var origEnvelope = baseBundle.getDsseEnvelope().orElseThrow();

    // Put a 16-byte hex digest under the "sha256" key and pass the exact same 16 bytes as
    // artifactDigest; verification must reject the wrong-length subject digest rather than
    // matching it and failing later on the DSSE signature.
    String shortHex = "ab".repeat(16);
    byte[] shortDigest = Hex.decodeStrict(shortHex);
    String badStatementJson =
        "{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{\"name\":\"artifact.txt\",\"digest\":{\"sha256\":\""
            + shortHex
            + "\"}}],\"predicateType\":\"https://example.com/predicate/v1\",\"predicate\":{}}";
    var modifiedBundle =
        ImmutableBundle.builder()
            .from(baseBundle)
            .dsseEnvelope(
                ImmutableDsseEnvelope.builder()
                    .from(origEnvelope)
                    .payload(badStatementJson.getBytes(StandardCharsets.UTF_8))
                    .build())
            .build();

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> publicVerifier.verify(shortDigest, modifiedBundle, VerificationOptions.empty()));
    Assertions.assertEquals("No matching subject found in DSSE payload", ex.getMessage());

    var artifact = Resources.getResource("dev/sigstore/samples/bundles/artifact.txt").getPath();
    var pathEx =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () ->
                publicVerifier.verify(
                    Path.of(artifact), modifiedBundle, VerificationOptions.empty()));
    Assertions.assertEquals("No matching subject found in DSSE payload", pathEx.getMessage());
  }

  private static Path createFifo(Path fifo) throws InterruptedException {
    try {
      int rc = new ProcessBuilder("mkfifo", fifo.toString()).start().waitFor();
      Assumptions.assumeTrue(rc == 0, "mkfifo failed with exit code " + rc);
    } catch (IOException ex) {
      Assumptions.abort("mkfifo not available: " + ex.getMessage());
    }
    return fifo;
  }

  @Test
  public void testVerify_ecdsaP384_ephemeralCertAndP384RekorV1Tlog(@TempDir Path tempDir)
      throws Exception {
    verifySyntheticP384EndToEnd(tempDir, false, false);
  }

  @Test
  public void testVerify_ecdsaP384_ephemeralCertAndP384RekorV2Tlog(@TempDir Path tempDir)
      throws Exception {
    verifySyntheticP384EndToEnd(tempDir, true, false);
  }

  @Test
  public void testVerify_ecdsaP384_dsseAndP384RekorV2Tlog(@TempDir Path tempDir) throws Exception {
    verifySyntheticP384EndToEnd(tempDir, true, true);
  }

  @Test
  public void testVerify_ecdsaP384_dsseDynamicSubjects(@TempDir Path tempDir) throws Exception {
    byte[] artifactBytes = "ecdsa p-384 dsse dynamic subjects\n".getBytes(StandardCharsets.UTF_8);
    byte[] sha256Digest = Hashing.sha256().hashBytes(artifactBytes).asBytes();
    byte[] sha384Digest = Hashing.sha384().hashBytes(artifactBytes).asBytes();
    byte[] sha512Digest = Hashing.sha512().hashBytes(artifactBytes).asBytes();
    String wrongSha256Hex =
        Hex.toHexString(Hashing.sha256().hashString("wrong", StandardCharsets.UTF_8).asBytes());
    String wrongSha384Hex =
        Hex.toHexString(Hashing.sha384().hashString("wrong", StandardCharsets.UTF_8).asBytes());

    // sha384-only subject
    verifySyntheticP384(
        tempDir.resolve("sha384-only"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha384": "%s"}}]
            """,
            Hex.toHexString(sha384Digest)),
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha384Digest, bundle, options);
        });

    // sha512-only subject
    verifySyntheticP384(
        tempDir.resolve("sha512-only"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha512": "%s"}}]
            """,
            Hex.toHexString(sha512Digest)),
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha512Digest, bundle, options);
        });

    // multi-subject / multi-algorithm match (subject[0] sha256 mismatch, subject[1] sha384 match)
    verifySyntheticP384(
        tempDir.resolve("multi-subject"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [
              {"name": "other.txt", "digest": {"sha256": "%s"}},
              {"name": "artifact.txt", "digest": {"sha384": "%s"}}
            ]
            """,
            wrongSha256Hex,
            Hex.toHexString(sha384Digest)),
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha384Digest, bundle, options);

          byte[] sha1LengthDigest = new byte[20];
          var badLenEx =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(sha1LengthDigest, bundle, options));
          Assertions.assertEquals(
              "No matching subject found in DSSE payload", badLenEx.getMessage());
        });

    // multi-algorithm subject with malformed hex ignored alongside valid sha256 and sha512
    verifySyntheticP384(
        tempDir.resolve("multi-alg-malformed"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [
              {
                "name": "artifact.txt",
                "digest": {
                  "sha384": "not-hex",
                  "sha256": "%s",
                  "sha512": "%s"
                }
              }
            ]
            """,
            Hex.toHexString(sha256Digest),
            Hex.toHexString(sha512Digest)),
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha256Digest, bundle, options);
          verifier.verify(sha512Digest, bundle, options);
        });

    // single subject with mixed match (wrong sha256, valid sha512): ANY digest match passes for
    // Path and matching byte[], while non-matching byte[] (sha256) fails
    verifySyntheticP384(
        tempDir.resolve("single-subject-mixed"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [
              {
                "name": "artifact.txt",
                "digest": {
                  "sha256": "%s",
                  "sha512": "%s"
                }
              }
            ]
            """,
            wrongSha256Hex,
            Hex.toHexString(sha512Digest)),
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha512Digest, bundle, options);

          var sha256Ex =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(sha256Digest, bundle, options));
          Assertions.assertEquals(
              "No matching subject found in DSSE payload", sha256Ex.getMessage());
        });

    // empty subject list
    verifySyntheticP384(
        tempDir.resolve("empty-subjects"),
        true,
        true,
        artifactBytes,
        "[]",
        (verifier, artifactPath, bundle, options) -> {
          var pathEx =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(artifactPath, bundle, options));
          Assertions.assertEquals("No matching subject found in DSSE payload", pathEx.getMessage());

          var digestEx =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(sha256Digest, bundle, options));
          Assertions.assertEquals(
              "No matching subject found in DSSE payload", digestEx.getMessage());
        });

    // Rekor v1 dsse:0.0.1 with sha512-only subject (P-384 + SHA-384 PAE signature)
    verifySyntheticP384(
        tempDir.resolve("rekor-v1-sha512"),
        false,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha512": "%s"}}]
            """,
            Hex.toHexString(sha512Digest)),
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha512Digest, bundle, options);
        });

    // Legacy Rekor v1 dsse:0.0.1 signed with P-384 + SHA-256 PAE signature (sigstore-go compat)
    verifySyntheticP384(
        tempDir.resolve("rekor-v1-legacy-sha256-sig"),
        false,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha256": "%s"}}]
            """,
            Hex.toHexString(sha256Digest)),
        "SHA256withECDSA",
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(sha256Digest, bundle, options);
        });

    // Rekor v2 hashedrekord:0.0.2 must NOT fall back to SHA-256 for a P-384 PAE signature
    verifySyntheticP384(
        tempDir.resolve("rekor-v2-sha256-sig-rejected"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha256": "%s"}}]
            """,
            Hex.toHexString(sha256Digest)),
        "SHA256withECDSA",
        (verifier, artifactPath, bundle, options) -> {
          var ex =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(artifactPath, bundle, options));
          Assertions.assertEquals("DSSE signature was not valid", ex.getMessage());
        });

    // supported algorithm mismatch
    verifySyntheticP384(
        tempDir.resolve("mismatch"),
        true,
        true,
        artifactBytes,
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha384": "%s"}}]
            """,
            wrongSha384Hex),
        (verifier, artifactPath, bundle, options) -> {
          var ex =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(artifactPath, bundle, options));
          Assertions.assertEquals("No matching subject found in DSSE payload", ex.getMessage());
        });

    // unsupported-only subject
    verifySyntheticP384(
        tempDir.resolve("unsupported"),
        true,
        true,
        artifactBytes,
        """
        [{"name": "artifact.txt", "digest": {"md5": "00000000000000000000000000000000"}}]
        """,
        (verifier, artifactPath, bundle, options) -> {
          var ex =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(artifactPath, bundle, options));
          Assertions.assertEquals("No matching subject found in DSSE payload", ex.getMessage());

          var digestEx =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(sha256Digest, bundle, options));
          Assertions.assertEquals(
              "No matching subject found in DSSE payload", digestEx.getMessage());
        });
  }

  @FunctionalInterface
  private interface SyntheticVerifierCheck {
    void check(
        KeylessVerifier verifier, Path artifactPath, Bundle bundle, VerificationOptions options)
        throws Exception;
  }

  private static void verifySyntheticP384EndToEnd(Path tempDir, boolean rekorV2, boolean dsse)
      throws Exception {
    byte[] artifactBytes = "ecdsa p-384 test artifact\n".getBytes(StandardCharsets.UTF_8);
    byte[] sha384Digest = Hashing.sha384().hashBytes(artifactBytes).asBytes();
    byte[] sha256Digest = Hashing.sha256().hashBytes(artifactBytes).asBytes();
    String subjectsJson =
        String.format(
            Locale.ROOT,
            """
            [{"name": "artifact.txt", "digest": {"sha256": "%s"}}]
            """,
            Hex.toHexString(sha256Digest));
    verifySyntheticP384(
        tempDir,
        rekorV2,
        dsse,
        artifactBytes,
        subjectsJson,
        (verifier, artifactPath, bundle, options) -> {
          verifier.verify(artifactPath, bundle, options);
          verifier.verify(dsse ? sha256Digest : sha384Digest, bundle, options);

          byte[] wrongDigest = dsse ? sha384Digest : sha256Digest;
          var wrongDigestEx =
              Assertions.assertThrows(
                  KeylessVerificationException.class,
                  () -> verifier.verify(wrongDigest, bundle, options));
          MatcherAssert.assertThat(
              wrongDigestEx.getMessage(),
              CoreMatchers.startsWith(
                  dsse
                      ? "No matching subject found in DSSE payload"
                      : "Provided artifact digest does not match digest used for verification"));
        });
  }

  private static void verifySyntheticP384(
      Path tempDir,
      boolean rekorV2,
      boolean dsse,
      byte[] artifactBytes,
      String subjectsJson,
      SyntheticVerifierCheck check)
      throws Exception {
    verifySyntheticP384(
        tempDir, rekorV2, dsse, artifactBytes, subjectsJson, "SHA384withECDSA", check);
  }

  private static void verifySyntheticP384(
      Path tempDir,
      boolean rekorV2,
      boolean dsse,
      byte[] artifactBytes,
      String subjectsJson,
      String artifactSigAlg,
      SyntheticVerifierCheck check)
      throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    var kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp384r1"));

    Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    String signerEmail = "p384@example.com";
    String oidcIssuer = "https://issuer.example.com";

    // Fulcio CA (P-384) and ephemeral leaf cert (P-384)
    KeyPair caKp = kpg.generateKeyPair();
    X500Name caName = new X500Name("CN=test-p384-ca,O=sigstore-test");
    X509Certificate caCert =
        new JcaX509CertificateConverter()
            .getCertificate(
                new JcaX509v3CertificateBuilder(
                        caName,
                        BigInteger.ONE,
                        Date.from(now.minus(Duration.ofHours(1))),
                        Date.from(now.plus(Duration.ofHours(1))),
                        caName,
                        caKp.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(
                        Extension.keyUsage,
                        true,
                        new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                    .build(
                        new JcaContentSignerBuilder("SHA384withECDSA").build(caKp.getPrivate())));

    KeyPair leafKp = kpg.generateKeyPair();
    X509Certificate leafCert =
        new JcaX509CertificateConverter()
            .getCertificate(
                new JcaX509v3CertificateBuilder(
                        caName,
                        BigInteger.TWO,
                        Date.from(now.minus(Duration.ofMinutes(1))),
                        Date.from(now.plus(Duration.ofMinutes(10))),
                        new X500Name(""),
                        leafKp.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                    .addExtension(
                        Extension.extendedKeyUsage,
                        false,
                        new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning))
                    .addExtension(
                        Extension.subjectAlternativeName,
                        true,
                        new GeneralNames(new GeneralName(GeneralName.rfc822Name, signerEmail)))
                    .addExtension(
                        new ASN1ObjectIdentifier("1.3.6.1.4.1.57264.1.8"),
                        false,
                        new DERUTF8String(oidcIssuer).getEncoded())
                    .build(
                        new JcaContentSignerBuilder("SHA384withECDSA").build(caKp.getPrivate())));

    // Artifact and signature (either direct messageSignature or in-toto DSSE envelope)
    Files.createDirectories(tempDir);
    Path artifactPath = tempDir.resolve("artifact.txt");
    Files.write(artifactPath, artifactBytes);
    byte[] sha384Digest = Hashing.sha384().hashBytes(artifactBytes).asBytes();
    Signature artifactSigner = Signature.getInstance(artifactSigAlg);
    artifactSigner.initSign(leafKp.getPrivate());

    byte[] logEntryDigest;
    byte[] artifactSig;
    Bundle.DsseEnvelope dsseEnvelope = null;
    if (dsse) {
      String statementJson =
          String.format(
              Locale.ROOT,
              """
              {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": %s,
                "predicateType": "https://example.com/predicate/v1",
                "predicate": {}
              }
              """,
              subjectsJson);
      byte[] payloadBytes = statementJson.getBytes(StandardCharsets.UTF_8);
      var unsignedEnvelope =
          ImmutableDsseEnvelope.builder()
              .payloadType(InTotoPayload.PAYLOAD_TYPE)
              .payload(payloadBytes)
              .addSignatures(ImmutableSignature.builder().sig(new byte[0]).build())
              .build();
      byte[] pae = unsignedEnvelope.getPAE();
      artifactSigner.update(pae);
      artifactSig = artifactSigner.sign();
      dsseEnvelope =
          ImmutableDsseEnvelope.builder()
              .payloadType(InTotoPayload.PAYLOAD_TYPE)
              .payload(payloadBytes)
              .addSignatures(ImmutableSignature.builder().sig(artifactSig).build())
              .build();
      logEntryDigest = Hashing.sha384().hashBytes(pae).asBytes();
    } else {
      artifactSigner.update(artifactBytes);
      artifactSig = artifactSigner.sign();
      logEntryDigest = sha384Digest;
    }

    // P-384 Rekor transparency log
    KeyPair tlogKp = kpg.generateKeyPair();
    byte[] tlogSpki = tlogKp.getPublic().getEncoded();
    byte[] tlogLogId = Hashing.sha256().hashBytes(tlogSpki).asBytes();
    byte[] tlogKeyHint = Arrays.copyOfRange(tlogLogId, 0, 4);
    String tlogHost = "rekor-p384.example.com";
    var tlog =
        ImmutableTransparencyLog.builder()
            .baseUrl(URI.create("https://" + tlogHost))
            .hashAlgorithm("SHA2_256")
            .logId(ImmutableLogId.builder().keyId(tlogLogId).build())
            .publicKey(
                ImmutablePublicKey.builder()
                    .rawBytes(tlogSpki)
                    .keyDetails("PKIX_ECDSA_P384_SHA_384")
                    .validFor(
                        ImmutableValidFor.builder().start(now.minus(Duration.ofHours(1))).build())
                    .build())
            .build();

    byte[] canonicalBodyBytes;
    if (!rekorV2 && !dsse) {
      canonicalBodyBytes =
          HashedRekordRequest.newHashedRekordRequest(
                  sha384Digest,
                  AlgorithmRegistry.HashAlgorithm.SHA2_384,
                  Certificates.toPemBytes(leafCert),
                  artifactSig)
              .toJsonPayload()
              .getBytes(StandardCharsets.UTF_8);
    } else if (!rekorV2) {
      String payloadSha256Hex =
          Hex.toHexString(Hashing.sha256().hashBytes(dsseEnvelope.getPayload()).asBytes());
      String envelopeJson =
          String.format(
              Locale.ROOT,
              """
              {
                "payloadType": "%s",
                "payload": "%s",
                "signatures": [{"sig": "%s"}]
              }
              """,
              dsseEnvelope.getPayloadType(),
              Base64.getEncoder().encodeToString(dsseEnvelope.getPayload()),
              Base64.getEncoder().encodeToString(artifactSig));
      String envelopeSha256Hex =
          Hex.toHexString(
              Hashing.sha256().hashString(envelopeJson, StandardCharsets.UTF_8).asBytes());
      String bodyJson =
          String.format(
              Locale.ROOT,
              """
              {
                "apiVersion": "0.0.1",
                "kind": "dsse",
                "spec": {
                  "envelopeHash": {"algorithm": "sha256", "value": "%s"},
                  "payloadHash": {"algorithm": "sha256", "value": "%s"},
                  "signatures": [{"signature": "%s", "verifier": "%s"}]
                }
              }
              """,
              envelopeSha256Hex,
              payloadSha256Hex,
              Base64.getEncoder().encodeToString(artifactSig),
              Base64.getEncoder().encodeToString(Certificates.toPemBytes(leafCert)));
      canonicalBodyBytes = bodyJson.getBytes(StandardCharsets.UTF_8);
    } else {
      var hrV2 =
          HashedRekordLogEntryV002.newBuilder()
              .setData(
                  HashOutput.newBuilder()
                      .setAlgorithm(HashAlgorithm.SHA2_384)
                      .setDigest(ByteString.copyFrom(logEntryDigest)))
              .setSignature(
                  dev.sigstore.proto.rekor.v2.Signature.newBuilder()
                      .setContent(ByteString.copyFrom(artifactSig))
                      .setVerifier(
                          Verifier.newBuilder()
                              .setKeyDetails(PublicKeyDetails.PKIX_ECDSA_P384_SHA_384)
                              .setX509Certificate(
                                  dev.sigstore.proto.common.v1.X509Certificate.newBuilder()
                                      .setRawBytes(ByteString.copyFrom(leafCert.getEncoded())))))
              .build();
      String hrV2Json = JsonFormat.printer().omittingInsignificantWhitespace().print(hrV2);
      String bodyJson =
          "{\"apiVersion\":\"0.0.2\",\"kind\":\"hashedrekord\",\"spec\":{\"hashedRekordV002\":"
              + hrV2Json
              + "}}";
      canonicalBodyBytes = bodyJson.getBytes(StandardCharsets.UTF_8);
    }

    String bodyB64 = Base64.getEncoder().encodeToString(canonicalBodyBytes);
    byte[] rootHash =
        Hashing.sha256()
            .newHasher()
            .putByte((byte) 0x00)
            .putBytes(canonicalBodyBytes)
            .hash()
            .asBytes();
    String cpHeader = tlogHost + "\n1\n" + Base64.getEncoder().encodeToString(rootHash) + "\n";
    Signature tlogSigner = Signature.getInstance("SHA384withECDSA");
    tlogSigner.initSign(tlogKp.getPrivate());
    tlogSigner.update(cpHeader.getBytes(StandardCharsets.UTF_8));
    byte[] cpSig = tlogSigner.sign();
    String checkpoint =
        cpHeader
            + "\n\u2014 "
            + tlogHost
            + " "
            + Base64.getEncoder().encodeToString(Bytes.concat(tlogKeyHint, cpSig))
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
            .integratedTime(rekorV2 ? 0L : now.getEpochSecond())
            .logID(Hex.toHexString(tlogLogId))
            .logIndex(0L)
            .verification(ImmutableVerification.builder().inclusionProof(inclusionProof).build())
            .build();

    var entry = baseEntry;
    if (!rekorV2) {
      tlogSigner.initSign(tlogKp.getPrivate());
      tlogSigner.update(baseEntry.getSignableContent());
      byte[] setSig = tlogSigner.sign();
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

    var trustedRootBuilder =
        ImmutableSigstoreTrustedRoot.builder()
            .addCAs(
                ImmutableCertificateAuthority.builder()
                    .subject(
                        ImmutableSubject.builder()
                            .commonName("test-p384-ca")
                            .organization("sigstore-test")
                            .build())
                    .uri(URI.create("https://fulcio.example.com"))
                    .certPath(Certificates.toCertPath(caCert))
                    .validFor(
                        ImmutableValidFor.builder().start(now.minus(Duration.ofHours(1))).build())
                    .build())
            .addTLogs(tlog);

    var bundleBuilder =
        ImmutableBundle.builder().certPath(Certificates.toCertPath(leafCert)).addEntries(entry);
    if (dsse) {
      bundleBuilder.dsseEnvelope(dsseEnvelope);
    } else {
      bundleBuilder.messageSignature(
          Bundle.MessageSignature.of(
              AlgorithmRegistry.HashAlgorithm.SHA2_384, sha384Digest, artifactSig));
    }

    if (rekorV2) {
      // P-384 TSA signing an RFC 3161 timestamp with SHA-384 message imprint
      KeyPair tsaRootKp = kpg.generateKeyPair();
      X500Name tsaRootName = new X500Name("CN=test-p384-tsa-root,O=sigstore-test");
      X509Certificate tsaRootCert =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          tsaRootName,
                          BigInteger.TEN,
                          Date.from(now.minus(Duration.ofHours(1))),
                          Date.from(now.plus(Duration.ofHours(1))),
                          tsaRootName,
                          tsaRootKp.getPublic())
                      .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                      .addExtension(
                          Extension.keyUsage,
                          true,
                          new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                      .build(
                          new JcaContentSignerBuilder("SHA384withECDSA")
                              .build(tsaRootKp.getPrivate())));

      KeyPair tsaLeafKp = kpg.generateKeyPair();
      X509Certificate tsaLeafCert =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          tsaRootName,
                          BigInteger.valueOf(11),
                          Date.from(now.minus(Duration.ofHours(1))),
                          Date.from(now.plus(Duration.ofHours(1))),
                          new X500Name("CN=test-p384-tsa,O=sigstore-test"),
                          tsaLeafKp.getPublic())
                      .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                      .addExtension(
                          Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                      .addExtension(
                          Extension.extendedKeyUsage,
                          true,
                          new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
                      .build(
                          new JcaContentSignerBuilder("SHA384withECDSA")
                              .build(tsaRootKp.getPrivate())));

      var digestCalcProvider = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
      var signerInfoGen =
          new JcaSignerInfoGeneratorBuilder(digestCalcProvider)
              .build(
                  new JcaContentSignerBuilder("SHA384withECDSA")
                      .setProvider("BC")
                      .build(tsaLeafKp.getPrivate()),
                  tsaLeafCert);
      var tokenGen =
          new TimeStampTokenGenerator(
              signerInfoGen,
              digestCalcProvider.get(
                  new org.bouncycastle.asn1.x509.AlgorithmIdentifier(TSPAlgorithms.SHA384)),
              new ASN1ObjectIdentifier("1.2.3.4"));
      tokenGen.addCertificates(new JcaCertStore(List.of(tsaLeafCert)));
      var tsReqGen = new TimeStampRequestGenerator();
      tsReqGen.setCertReq(true);
      var tsReq =
          tsReqGen.generate(
              TSPAlgorithms.SHA384, Hashing.sha384().hashBytes(artifactSig).asBytes());
      var tsResp =
          new TimeStampResponseGenerator(tokenGen, Set.of(TSPAlgorithms.SHA384))
              .generate(tsReq, BigInteger.ONE, Date.from(now));

      bundleBuilder.addTimestamps(
          ImmutableTimestamp.builder().rfc3161Timestamp(tsResp.getEncoded()).build());
      trustedRootBuilder.addTSAs(
          ImmutableCertificateAuthority.builder()
              .subject(
                  ImmutableSubject.builder()
                      .commonName("test-p384-tsa-root")
                      .organization("sigstore-test")
                      .build())
              .uri(URI.create("https://tsa.example.com"))
              .certPath(Certificates.toCertPath(List.of(tsaLeafCert, tsaRootCert)))
              .validFor(ImmutableValidFor.builder().start(now.minus(Duration.ofHours(1))).build())
              .build());
    }

    var trustedRoot = trustedRootBuilder.build();
    var verifier = KeylessVerifier.builder().trustedRootProvider(() -> trustedRoot).build();
    var options =
        VerificationOptions.builder()
            .ctLogOptions(CTLogOptions.builder().isEnabled(false).build())
            .addCertificateMatchers(
                CertificateMatcher.fulcio()
                    .subjectAlternativeName(StringMatcher.string(signerEmail))
                    .issuer(StringMatcher.string(oidcIssuer))
                    .build())
            .build();

    var bundle = bundleBuilder.build();
    check.check(verifier, artifactPath, bundle, options);
  }

  // A real SLSA build-provenance attestation from a GitHub *private* repository: no
  // transparency-log entry, no CT log, signed RFC 3161 timestamp only. See the README in the
  // fixture directory for provenance and how it was obtained.
  private static final String GH_PRIVATE_DIR =
      "dev/sigstore/samples/bundles/github-private-no-tlog/";
  private static final String GH_PRIVATE_SIGNER_SAN =
      "https://github.com/neverendingsupport/slsa-attestations/.github/workflows/attest.yml@9f6d9dc1bfc02986955721eb15f89ad618f1cedb";
  private static final String GH_PRIVATE_OIDC_ISSUER =
      "https://token.actions.githubusercontent.com";
  // sha256 of one of the artifacts recorded as a subject in the attestation.
  private static final String GH_PRIVATE_SUBJECT_SHA256 =
      "caa015ef69e9bc31a41322d6c71563ed9600c75bb988e4d639b1edc578580551";

  @Test
  public void testVerify_noTransparencyLog_gitHubPrivateInstance(@TempDir Path tempDir)
      throws Exception {
    var bundle = gitHubPrivateBundle();
    var verifier = gitHubPrivateVerifier(tempDir);
    var options =
        gitHubPrivateOptions()
            .addCertificateMatchers(
                CertificateMatcher.fulcio()
                    .subjectAlternativeName(StringMatcher.string(GH_PRIVATE_SIGNER_SAN))
                    .issuer(StringMatcher.string(GH_PRIVATE_OIDC_ISSUER))
                    .build())
            .build();

    Assertions.assertDoesNotThrow(
        () ->
            verifier.verify(
                BaseEncoding.base16().lowerCase().decode(GH_PRIVATE_SUBJECT_SHA256),
                bundle,
                options));
  }

  @Test
  public void testVerify_noTransparencyLog_rejectedWithoutOptIn(@TempDir Path tempDir)
      throws Exception {
    var bundle = gitHubPrivateBundle();
    var verifier = gitHubPrivateVerifier(tempDir);

    // Default options do not permit skipping the transparency log, so the bundle is rejected.
    Assertions.assertThrows(
        KeylessVerificationException.class,
        () ->
            verifier.verify(
                BaseEncoding.base16().lowerCase().decode(GH_PRIVATE_SUBJECT_SHA256),
                bundle,
                VerificationOptions.empty()));
  }

  @Test
  public void testVerify_noTransparencyLog_optInStillChecksArtifactDigest(@TempDir Path tempDir)
      throws Exception {
    var bundle = gitHubPrivateBundle();
    var verifier = gitHubPrivateVerifier(tempDir);
    var options = gitHubPrivateOptions().build();

    // Relaxing the tlog/CT requirements does not relax the rest: the artifact digest must still be
    // one of the attested subjects.
    var badArtifactDigest =
        Hashing.sha256().hashString("nonsense", StandardCharsets.UTF_8).asBytes();
    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> verifier.verify(badArtifactDigest, bundle, options));
    Assertions.assertEquals("No matching subject found in DSSE payload", ex.getMessage());
  }

  // A private-deployment policy: neither a transparency-log entry nor an SCT is required.
  private static ImmutableVerificationOptions.Builder gitHubPrivateOptions() {
    return VerificationOptions.builder()
        .tLogOptions(TLogOptions.builder().isEnabled(false).build())
        .ctLogOptions(CTLogOptions.builder().isEnabled(false).build());
  }

  private static Bundle gitHubPrivateBundle() throws Exception {
    return Bundle.from(
        new StringReader(
            Resources.toString(
                Resources.getResource(GH_PRIVATE_DIR + "attestation.sigstore.json"),
                StandardCharsets.UTF_8)));
  }

  private static KeylessVerifier gitHubPrivateVerifier(Path tempDir) throws Exception {
    var jsonl =
        Resources.toString(
            Resources.getResource(GH_PRIVATE_DIR + "trusted_root.jsonl"), StandardCharsets.UTF_8);
    var gitHubTrustedRoot =
        jsonl
            .lines()
            .filter(line -> line.contains("fulcio.githubapp.com"))
            .findFirst()
            .orElseThrow(
                () ->
                    new IllegalStateException("no GitHub trust root found in trusted_root.jsonl"));
    var trustedRootPath = tempDir.resolve("github-trusted-root.json");
    Files.writeString(trustedRootPath, gitHubTrustedRoot);
    return KeylessVerifier.builder()
        .trustedRootProvider(TrustedRootProvider.from(trustedRootPath))
        .build();
  }
}
