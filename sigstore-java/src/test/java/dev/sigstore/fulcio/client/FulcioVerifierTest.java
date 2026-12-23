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
package dev.sigstore.fulcio.client;

import com.google.common.hash.Hashing;
import com.google.common.io.Resources;
import dev.sigstore.ImmutableCTLogOptions;
import dev.sigstore.VerificationOptions.CTLogOptions;
import dev.sigstore.bundle.Bundle;
import dev.sigstore.encryption.certificates.Certificates;
import dev.sigstore.encryption.certificates.transparency.CTConstants;
import dev.sigstore.encryption.certificates.transparency.CertificateEntry;
import dev.sigstore.encryption.certificates.transparency.DigitallySigned;
import dev.sigstore.encryption.certificates.transparency.Serialization;
import dev.sigstore.encryption.certificates.transparency.SignedCertificateTimestamp;
import dev.sigstore.trustroot.CertificateAuthority;
import dev.sigstore.trustroot.ImmutableCertificateAuthority;
import dev.sigstore.trustroot.ImmutableLogId;
import dev.sigstore.trustroot.ImmutablePublicKey;
import dev.sigstore.trustroot.ImmutableSubject;
import dev.sigstore.trustroot.ImmutableTransparencyLog;
import dev.sigstore.trustroot.ImmutableValidFor;
import dev.sigstore.trustroot.SigstoreTrustedRoot;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.CertPath;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

public class FulcioVerifierTest {
  private static String certs;
  private static String certsWithEmbeddedSct;
  private static String bundleFile;

  private static SigstoreTrustedRoot trustRoot;

  @BeforeAll
  public static void loadResources() throws IOException {
    certs =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/fulcio-response/valid/cert.pem"),
            StandardCharsets.UTF_8);

    certsWithEmbeddedSct =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/fulcio-response/valid/certWithSct.pem"),
            StandardCharsets.UTF_8);

    bundleFile =
        Resources.toString(
            Resources.getResource("dev/sigstore/samples/bundles/bundle.sigstore"),
            StandardCharsets.UTF_8);
  }

  @BeforeAll
  public static void initTrustRoot() throws Exception {
    trustRoot =
        SigstoreTrustedRoot.from(
            Resources.getResource("dev/sigstore/trustroot/trusted_root.json").openStream());
  }

  @Test
  public void testVerifySct_nullCtLogKey() throws Exception {
    var signingCertificate = Certificates.fromPemChain(certsWithEmbeddedSct);
    var fulcioVerifier =
        FulcioVerifier.newFulcioVerifier(trustRoot.getCAs(), Collections.emptyList());
    try {
      fulcioVerifier.verifySigningCertificate(
          signingCertificate,
          enabledCTLog(),
          Certificates.getLeaf(signingCertificate).getNotBefore().toInstant());
      Assertions.fail();
    } catch (FulcioVerificationException fve) {
      Assertions.assertEquals("No ct logs were provided to verifier", fve.getMessage());
    }
  }

  @Test
  public void testVerifySct_noSct() throws Exception {
    var signingCertificate = Certificates.fromPemChain(certs);
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(trustRoot);

    try {
      fulcioVerifier.verifySct(signingCertificate, enabledCTLog());
      Assertions.fail();
    } catch (FulcioVerificationException fve) {
      Assertions.assertEquals("No valid SCTs were found during verification", fve.getMessage());
    }
  }

  @Test
  public void validSigningCertAndEmbeddedSct() throws Exception {
    var signingCertificate = Certificates.fromPemChain(certsWithEmbeddedSct);
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(trustRoot);

    fulcioVerifier.verifySigningCertificate(
        signingCertificate,
        enabledCTLog(),
        Certificates.getLeaf(signingCertificate).getNotBefore().toInstant());
  }

  @Test
  public void validBundle() throws Exception {
    var bundle = Bundle.from(new StringReader(bundleFile));
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(trustRoot);

    Assertions.assertEquals(1, bundle.getCertPath().getCertificates().size());
    fulcioVerifier.verifySigningCertificate(
        bundle.getCertPath(),
        enabledCTLog(),
        bundle.getEntries().get(0).getIntegratedTimeInstant());
  }

  @Test
  public void invalidEmbeddedSct() throws Exception {
    var signingCertificate = Certificates.fromPemChain(certsWithEmbeddedSct);
    var fulcioVerifier =
        FulcioVerifier.newFulcioVerifier(
            trustRoot.getCAs(),
            List.of(
                ImmutableTransparencyLog.builder()
                    .from(trustRoot.getCTLogs().get(0))
                    .logId(
                        ImmutableLogId.builder()
                            .keyId("abcd".getBytes(StandardCharsets.UTF_8))
                            .build())
                    .build()));

    var fve =
        Assertions.assertThrows(
            FulcioVerificationException.class,
            () -> fulcioVerifier.verifySct(signingCertificate, enabledCTLog()));
    Assertions.assertEquals("No valid SCTs were found, all(1) SCTs were invalid", fve.getMessage());
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("validLeafProfiles")
  public void validLeafProfile(String caseName, LeafFactory leafFactory) throws Exception {
    var ca = new TestCa();
    var leaf = leafFactory.create(ca);
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(List.of(ca.authority), List.of());

    fulcioVerifier.verifySigningCertificate(Certificates.toCertPath(leaf), disabledCTLog(), ca.now);
  }

  static Stream<Arguments> validLeafProfiles() {
    return Stream.of(
        valid("standard code-signing leaf", ca -> ca.leaf().build()),
        valid(
            "leaf without BasicConstraints",
            ca -> ca.leaf().without(Extension.basicConstraints).build()),
        valid(
            "leaf with non-critical BasicConstraints (CA:FALSE)",
            ca -> ca.leaf().bc(false, false).build()),
        valid(
            "leaf with critical ExtendedKeyUsage",
            ca -> ca.leaf().eku(true, KeyPurposeId.id_kp_codeSigning).build()));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("invalidLeafProfiles")
  public void invalidLeafProfile(
      String caseName,
      LeafFactory leafFactory,
      String expectedMessage,
      @Nullable Class<? extends Throwable> expectedCause)
      throws Exception {
    var ca = new TestCa();
    var leaf = leafFactory.create(ca);
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(List.of(ca.authority), List.of());

    var fve =
        Assertions.assertThrows(
            FulcioVerificationException.class,
            () ->
                fulcioVerifier.verifySigningCertificate(
                    Certificates.toCertPath(leaf), disabledCTLog(), ca.now));
    Assertions.assertEquals(expectedMessage, fve.getMessage());
    if (expectedCause != null) {
      Assertions.assertInstanceOf(expectedCause, fve.getCause());
    }
  }

  static Stream<Arguments> invalidLeafProfiles() {
    return Stream.of(
        invalid(
            "X.509 v1 certificate",
            TestCa::issueV1Leaf,
            "Signing certificate must be X.509 v3, but was v1"),
        invalid(
            "malformed non-critical BasicConstraints",
            ca -> ca.leaf().ext(Extension.basicConstraints, false, new byte[] {1, 2, 3}).build(),
            "Could not parse signing certificate BasicConstraints extension",
            IOException.class),
        invalid(
            "empty non-critical BasicConstraints",
            ca -> ca.leaf().ext(Extension.basicConstraints, false, new byte[0]).build(),
            "Could not parse signing certificate BasicConstraints extension"),
        invalid(
            "non-SEQUENCE non-critical BasicConstraints",
            ca -> ca.leaf().ext(Extension.basicConstraints, false, new byte[] {0x05, 0x00}).build(),
            "Could not parse signing certificate BasicConstraints extension",
            IllegalArgumentException.class),
        invalid(
            "CA certificate in leaf position (critical)",
            ca -> ca.leaf().bc(true, true).build(),
            "Signing certificate must not be a CA"),
        invalid(
            "CA certificate in leaf position (non-critical)",
            ca -> ca.leaf().bc(false, true).build(),
            "Signing certificate must not be a CA"),
        invalid(
            "missing KeyUsage",
            ca -> ca.leaf().without(Extension.keyUsage).build(),
            "Signing certificate is missing KeyUsage extension"),
        invalid(
            "non-critical KeyUsage",
            ca -> ca.leaf().ku(false, KeyUsage.digitalSignature).build(),
            "Signing certificate KeyUsage extension must be marked critical"),
        invalid(
            "KeyUsage includes extra usages",
            ca -> ca.leaf().ku(KeyUsage.digitalSignature | KeyUsage.keyCertSign).build(),
            "Signing certificate key usage must only include digitalSignature"),
        invalid(
            "KeyUsage missing digitalSignature",
            ca -> ca.leaf().ku(KeyUsage.keyEncipherment).build(),
            "Signing certificate key usage does not include digitalSignature"),
        invalid(
            "missing ExtendedKeyUsage",
            ca -> ca.leaf().without(Extension.extendedKeyUsage).build(),
            "Signing certificate is missing ExtendedKeyUsage extension"),
        invalid(
            "malformed non-critical ExtendedKeyUsage",
            ca -> ca.leaf().ext(Extension.extendedKeyUsage, false, new byte[] {1, 2, 3}).build(),
            "Could not parse signing certificate ExtendedKeyUsage extension"),
        invalid(
            "ExtendedKeyUsage without codeSigning (serverAuth)",
            ca -> ca.leaf().eku(false, KeyPurposeId.id_kp_serverAuth).build(),
            "Signing certificate extended key usage does not include codeSigning"),
        invalid(
            "ExtendedKeyUsage with anyExtendedKeyUsage only",
            ca -> ca.leaf().eku(false, KeyPurposeId.anyExtendedKeyUsage).build(),
            "Signing certificate extended key usage does not include codeSigning"),
        invalid(
            "ExtendedKeyUsage with multiple EKUs including codeSigning",
            ca ->
                ca.leaf()
                    .eku(false, KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_codeSigning)
                    .build(),
            "Signing certificate extended key usage must only include codeSigning"));
  }

  private static Arguments valid(String name, LeafFactory leaf) {
    return Arguments.of(name, leaf);
  }

  private static Arguments invalid(String name, LeafFactory leaf, String expectedMessage) {
    return invalid(name, leaf, expectedMessage, null);
  }

  private static Arguments invalid(
      String name,
      LeafFactory leaf,
      String expectedMessage,
      @Nullable Class<? extends Throwable> expectedCause) {
    return Arguments.of(name, leaf, expectedMessage, expectedCause);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("validIntermediateProfiles")
  public void validIntermediateProfile(
      String caseName, byte @Nullable [] intermediateEkuBytes, boolean intermediateInCaCertPath)
      throws Exception {
    var ca = new TestCa();
    var chain = ca.issueWithIntermediate(intermediateEkuBytes, intermediateInCaCertPath);
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(List.of(chain.authority), List.of());

    fulcioVerifier.verifySigningCertificate(chain.signingCertificate, disabledCTLog(), ca.now);
  }

  static Stream<Arguments> validIntermediateProfiles() throws Exception {
    var codeSigningEku = new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning).getEncoded();
    return Stream.of(
        Arguments.of("codeSigning EKU (bundle chain)", codeSigningEku, false),
        Arguments.of("without EKU (bundle chain)", null, false),
        Arguments.of("codeSigning EKU (CA certPath)", codeSigningEku, true),
        Arguments.of("without EKU (CA certPath)", null, true));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("invalidIntermediateProfiles")
  public void invalidIntermediateProfile(
      String caseName,
      byte[] intermediateEkuBytes,
      boolean intermediateInCaCertPath,
      String expectedMessage)
      throws Exception {
    var ca = new TestCa();
    var chain = ca.issueWithIntermediate(intermediateEkuBytes, intermediateInCaCertPath);
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(List.of(chain.authority), List.of());

    var fve =
        Assertions.assertThrows(
            FulcioVerificationException.class,
            () ->
                fulcioVerifier.verifySigningCertificate(
                    chain.signingCertificate, disabledCTLog(), ca.now));
    Assertions.assertEquals(expectedMessage, fve.getMessage());
  }

  static Stream<Arguments> invalidIntermediateProfiles() throws Exception {
    var serverAuthEku = new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth).getEncoded();
    var anyEku = new ExtendedKeyUsage(KeyPurposeId.anyExtendedKeyUsage).getEncoded();
    var malformedEku = new byte[] {1, 2, 3};
    var missingCodeSigning =
        "Intermediate certificate extended key usage does not include codeSigning";
    var unparseableEku = "Could not parse intermediate certificate ExtendedKeyUsage extension";
    return Stream.of(
        Arguments.of("serverAuth EKU (bundle chain)", serverAuthEku, false, missingCodeSigning),
        Arguments.of("anyExtendedKeyUsage only (bundle chain)", anyEku, false, missingCodeSigning),
        Arguments.of(
            "malformed non-critical EKU (bundle chain)", malformedEku, false, unparseableEku),
        Arguments.of("serverAuth EKU (CA certPath)", serverAuthEku, true, missingCodeSigning),
        Arguments.of("anyExtendedKeyUsage only (CA certPath)", anyEku, true, missingCodeSigning),
        Arguments.of(
            "malformed non-critical EKU (CA certPath)", malformedEku, true, unparseableEku));
  }

  @Test
  public void validSigningCert_ecdsaP384LeafAndEmbeddedP384Sct() throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp384r1"));
    var ctKeyPair = kpg.generateKeyPair();
    byte[] ctKeyBytes = ctKeyPair.getPublic().getEncoded();
    byte[] ctLogId = Hashing.sha256().hashBytes(ctKeyBytes).asBytes();

    var testCa = new TestCa();
    var p384CtLog =
        ImmutableTransparencyLog.builder()
            .baseUrl(URI.create("https://ct-p384.example.com"))
            .hashAlgorithm("SHA2_256")
            .logId(ImmutableLogId.builder().keyId(ctLogId).build())
            .publicKey(
                ImmutablePublicKey.builder()
                    .rawBytes(ctKeyBytes)
                    .keyDetails("PKIX_ECDSA_P384_SHA_384")
                    .validFor(
                        ImmutableValidFor.builder()
                            .start(testCa.now.minus(Duration.ofHours(1)))
                            .build())
                    .build())
            .build();

    // Build an ephemeral ECDSA P-384 precertificate, sign an RFC 6962 SCT with the P-384 CT log
    // key using SHA384withECDSA, embed the SCT list extension, and verify end-to-end.
    var p384LeafKey = kpg.generateKeyPair().getPublic();
    var precert = testCa.leaf().buildWithPublicKey(p384LeafKey);
    byte[] issuerKeyHash =
        Hashing.sha256().hashBytes(testCa.rootCert.getPublicKey().getEncoded()).asBytes();
    var certEntry =
        CertificateEntry.createForPrecertificate(precert.getTBSCertificate(), issuerKeyHash);
    long sctTimestamp = testCa.now.toEpochMilli();
    var sctTemplate =
        new SignedCertificateTimestamp(
            SignedCertificateTimestamp.Version.V1,
            ctLogId,
            sctTimestamp,
            new byte[0],
            new DigitallySigned(
                DigitallySigned.HashAlgorithm.SHA384,
                DigitallySigned.SignatureAlgorithm.ECDSA,
                new byte[0]),
            SignedCertificateTimestamp.Origin.EMBEDDED);
    Signature sctSigner = Signature.getInstance("SHA384withECDSA");
    sctSigner.initSign(ctKeyPair.getPrivate());
    sctSigner.update(sctTemplate.encodeTBS(certEntry));
    byte[] sctSigBytes = sctSigner.sign();

    byte[] sctListExtValue = encodeEmbeddedSctListExtension(ctLogId, sctTimestamp, sctSigBytes);
    var leafWithSct =
        testCa
            .leaf()
            .ext(new ASN1ObjectIdentifier(CTConstants.X509_SCT_LIST_OID), false, sctListExtValue)
            .buildWithPublicKey(p384LeafKey);

    var verifier = FulcioVerifier.newFulcioVerifier(List.of(testCa.authority), List.of(p384CtLog));
    verifier.verifySigningCertificate(
        Certificates.toCertPath(leafWithSct), enabledCTLog(), testCa.now);

    // Tampering with the SCT signature must fail verification.
    byte[] badSigBytes = sctSigBytes.clone();
    badSigBytes[badSigBytes.length - 1] ^= 0x01;
    var leafWithBadSct =
        testCa
            .leaf()
            .ext(
                new ASN1ObjectIdentifier(CTConstants.X509_SCT_LIST_OID),
                false,
                encodeEmbeddedSctListExtension(ctLogId, sctTimestamp, badSigBytes))
            .buildWithPublicKey(p384LeafKey);
    var ex =
        Assertions.assertThrows(
            FulcioVerificationException.class,
            () ->
                verifier.verifySigningCertificate(
                    Certificates.toCertPath(leafWithBadSct), enabledCTLog(), testCa.now));
    Assertions.assertEquals("No valid SCTs were found, all(1) SCTs were invalid", ex.getMessage());
  }

  private static byte[] encodeEmbeddedSctListExtension(
      byte[] ctLogId, long timestampMillis, byte[] signatureBytes) throws Exception {
    var sctOut = new ByteArrayOutputStream();
    Serialization.writeNumber(sctOut, 0, CTConstants.VERSION_LENGTH); // V1
    Serialization.writeFixedBytes(sctOut, ctLogId);
    Serialization.writeNumber(sctOut, timestampMillis, CTConstants.TIMESTAMP_LENGTH);
    Serialization.writeVariableBytes(sctOut, new byte[0], CTConstants.EXTENSIONS_LENGTH_BYTES);
    Serialization.writeNumber(sctOut, 5, CTConstants.HASH_ALGORITHM_LENGTH); // SHA384
    Serialization.writeNumber(sctOut, 3, CTConstants.SIGNATURE_ALGORITHM_LENGTH); // ECDSA
    Serialization.writeVariableBytes(sctOut, signatureBytes, CTConstants.SIGNATURE_LENGTH_BYTES);
    byte[] serializedSct = sctOut.toByteArray();

    var listBody = new ByteArrayOutputStream();
    Serialization.writeVariableBytes(
        listBody, serializedSct, CTConstants.SERIALIZED_SCT_LENGTH_BYTES);
    var listOut = new ByteArrayOutputStream();
    Serialization.writeVariableBytes(
        listOut, listBody.toByteArray(), CTConstants.SCT_LIST_LENGTH_BYTES);
    return new DEROctetString(listOut.toByteArray()).getEncoded();
  }

  @Test
  public void verifySigningCertificate_caRetiredBeforeSigningTime() throws Exception {
    var ca = new TestCa();
    var certPath = Certificates.toCertPath(ca.leaf().build());
    // Leaf notBefore is ca.now - 1m (inside CA validFor), while signingTime ca.now is after CA
    // retirement.
    var retired = ca.retiredAt(ca.now.minus(Duration.ofSeconds(30)));
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(List.of(retired), List.of());

    var fve =
        Assertions.assertThrows(
            FulcioVerificationException.class,
            () -> fulcioVerifier.verifySigningCertificate(certPath, disabledCTLog(), ca.now));
    Assertions.assertEquals(
        "No valid Certificate Authorities found when validating certificate", fve.getMessage());
  }

  @Test
  public void verifySigningCertificate_leafExpiredAtSigningTime() throws Exception {
    var ca = new TestCa();
    var certPath = Certificates.toCertPath(ca.leaf().build());
    var fulcioVerifier = FulcioVerifier.newFulcioVerifier(List.of(ca.authority), List.of());

    // CA is still valid at ca.now + 20m, while the leaf expired at ca.now + 10m; PKIX must fail
    // against signingTime rather than leaf.notBefore.
    var fve =
        Assertions.assertThrows(
            FulcioVerificationException.class,
            () ->
                fulcioVerifier.verifySigningCertificate(
                    certPath, disabledCTLog(), ca.now.plus(Duration.ofMinutes(20))));
    Assertions.assertTrue(
        fve.getMessage().startsWith("Certificate was not verifiable against CAs"),
        "unexpected error: " + fve.getMessage());
  }

  private static @NonNull ImmutableCTLogOptions enabledCTLog() {
    return CTLogOptions.builder().isEnabled(true).build();
  }

  private static @NonNull ImmutableCTLogOptions disabledCTLog() {
    return CTLogOptions.builder().isEnabled(false).build();
  }

  @FunctionalInterface
  private interface LeafFactory {
    X509Certificate create(TestCa ca) throws Exception;
  }

  /** A self-signed CA, standing in for a private deployment's fulcio CA. */
  private static class TestCa {
    private final X500Name name = new X500Name("CN=test-ca,O=test");
    private final KeyPair keyPair;
    private final X509Certificate rootCert;
    private final CertificateAuthority authority;
    private final Instant now = Instant.now();

    TestCa() throws Exception {
      keyPair = newKeyPair();
      var root =
          new JcaX509v3CertificateBuilder(
                  name,
                  BigInteger.ONE,
                  Date.from(now.minus(Duration.ofHours(1))),
                  Date.from(now.plus(Duration.ofHours(1))),
                  name,
                  keyPair.getPublic())
              .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
              .addExtension(
                  Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
      rootCert = toX509(root.build(signer()));
      authority = authorityWith(Certificates.toCertPath(rootCert));
    }

    private CertificateAuthority authorityWith(CertPath certPath) {
      return ImmutableCertificateAuthority.builder()
          .certPath(certPath)
          .uri(URI.create("https://fulcio.test"))
          .validFor(ImmutableValidFor.builder().start(now.minus(Duration.ofHours(1))).build())
          .subject(ImmutableSubject.builder().organization("test").commonName("test").build())
          .build();
    }

    CertificateAuthority retiredAt(Instant end) {
      return ImmutableCertificateAuthority.builder()
          .from(authority)
          .validFor(
              ImmutableValidFor.builder().start(now.minus(Duration.ofHours(1))).end(end).build())
          .build();
    }

    LeafBuilder leaf() throws Exception {
      return new LeafBuilder();
    }

    private class LeafBuilder {
      private final Map<ASN1ObjectIdentifier, Extension> extensions = new LinkedHashMap<>();

      LeafBuilder() throws Exception {
        ext(
            Extension.subjectAlternativeName,
            true,
            new GeneralNames(new GeneralName(GeneralName.rfc822Name, "test@test.com"))
                .getEncoded());
        bc(true, false);
        ku(KeyUsage.digitalSignature);
        eku(false, KeyPurposeId.id_kp_codeSigning);
      }

      LeafBuilder bc(boolean critical, boolean isCa) throws Exception {
        return ext(Extension.basicConstraints, critical, new BasicConstraints(isCa).getEncoded());
      }

      LeafBuilder ku(int usage) throws Exception {
        return ku(true, usage);
      }

      LeafBuilder ku(boolean critical, int usage) throws Exception {
        return ext(Extension.keyUsage, critical, new KeyUsage(usage).getEncoded());
      }

      LeafBuilder eku(boolean critical, KeyPurposeId... purposes) throws Exception {
        return ext(
            Extension.extendedKeyUsage, critical, new ExtendedKeyUsage(purposes).getEncoded());
      }

      LeafBuilder without(ASN1ObjectIdentifier oid) {
        extensions.remove(oid);
        return this;
      }

      LeafBuilder ext(ASN1ObjectIdentifier oid, boolean critical, byte[] value) {
        extensions.put(oid, new Extension(oid, critical, value));
        return this;
      }

      X509Certificate build() throws Exception {
        return build(name, signer(), newKeyPair().getPublic());
      }

      X509Certificate buildWithPublicKey(java.security.PublicKey publicKey) throws Exception {
        return build(name, signer(), publicKey);
      }

      X509Certificate build(X500Name issuer, ContentSigner contentSigner) throws Exception {
        return build(issuer, contentSigner, newKeyPair().getPublic());
      }

      X509Certificate build(
          X500Name issuer, ContentSigner contentSigner, java.security.PublicKey publicKey)
          throws Exception {
        var builder =
            new JcaX509v3CertificateBuilder(
                issuer,
                BigInteger.TWO,
                Date.from(now.minus(Duration.ofMinutes(1))),
                Date.from(now.plus(Duration.ofMinutes(10))),
                new X500Name(""),
                publicKey);
        for (var extension : extensions.values()) {
          builder.addExtension(extension);
        }
        return toX509(builder.build(contentSigner));
      }
    }

    X509Certificate issueV1Leaf() throws Exception {
      var leaf =
          new JcaX509v1CertificateBuilder(
              name,
              BigInteger.TWO,
              Date.from(now.minus(Duration.ofMinutes(1))),
              Date.from(now.plus(Duration.ofMinutes(10))),
              new X500Name("CN=v1-leaf"),
              newKeyPair().getPublic());
      return toX509(leaf.build(signer()));
    }

    private static final class IntermediateChain {
      final CertificateAuthority authority;
      final CertPath signingCertificate;

      IntermediateChain(CertificateAuthority authority, CertPath signingCertificate) {
        this.authority = authority;
        this.signingCertificate = signingCertificate;
      }
    }

    IntermediateChain issueWithIntermediate(
        byte @Nullable [] intermediateEkuBytes, boolean intermediateInCaCertPath) throws Exception {
      var intKeyPair = newKeyPair();
      var intName = new X500Name("CN=test-intermediate,O=test");
      var intBuilder =
          new JcaX509v3CertificateBuilder(
                  name,
                  BigInteger.valueOf(3),
                  Date.from(now.minus(Duration.ofMinutes(5))),
                  Date.from(now.plus(Duration.ofMinutes(30))),
                  intName,
                  intKeyPair.getPublic())
              .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
              .addExtension(
                  Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
      if (intermediateEkuBytes != null) {
        intBuilder.addExtension(Extension.extendedKeyUsage, false, intermediateEkuBytes);
      }
      var intermediate = toX509(intBuilder.build(signer()));
      var intSigner = new JcaContentSignerBuilder("SHA256withECDSA").build(intKeyPair.getPrivate());
      var leaf = leaf().build(intName, intSigner);
      if (intermediateInCaCertPath) {
        return new IntermediateChain(
            authorityWith(Certificates.toCertPath(List.of(intermediate, rootCert))),
            Certificates.toCertPath(leaf));
      }
      return new IntermediateChain(authority, Certificates.toCertPath(List.of(leaf, intermediate)));
    }

    private ContentSigner signer() throws Exception {
      return new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate());
    }

    private static X509Certificate toX509(X509CertificateHolder holder) throws Exception {
      return new JcaX509CertificateConverter().getCertificate(holder);
    }

    private static KeyPair newKeyPair() throws Exception {
      var keyPairGenerator = KeyPairGenerator.getInstance("EC");
      keyPairGenerator.initialize(256);
      return keyPairGenerator.generateKeyPair();
    }
  }
}
