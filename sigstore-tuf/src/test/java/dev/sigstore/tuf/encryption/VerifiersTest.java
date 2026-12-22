/*
 * Copyright 2024 The Sigstore Authors.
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
package dev.sigstore.tuf.encryption;

import com.google.common.io.Resources;
import dev.sigstore.tuf.model.ImmutableKey;
import dev.sigstore.tuf.model.Key;
import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X962Parameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

public class VerifiersTest {

  static final String RSA_PUB_PATH = "dev/sigstore/samples/keys/test-rsa.pub";
  static final String EC_PUB_PATH = "dev/sigstore/samples/keys/test-ec.pub";
  static final String MLDSA_PUB_PATH = "dev/sigstore/samples/keys/test-mldsa.pub";
  private static final String ED25519_PUB_HEX =
      "2d7218ce609f85de4b0d29d9e679cfd73e96756652f7069a0cf00acb752e5d3c";

  @Test
  public void newVerifierRSA() throws Exception {
    var key = tufKey("rsa", "rsassa-pss-sha256", readResource(RSA_PUB_PATH));
    Assertions.assertTrue(Verifiers.newVerifier(key) instanceof RsaPssVerifier);
  }

  @Test
  public void newVerifierRSA_unsupportedScheme() throws Exception {
    var key = tufKey("rsa", "rsa-junk", readResource(RSA_PUB_PATH));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierRSA_mismatchedEcPemKey() throws Exception {
    var key = tufKey("rsa", "rsassa-pss-sha256", readResource(EC_PUB_PATH));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierRSA_evenExponentRejected() throws Exception {
    var kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    var pub = (RSAPublicKey) kpg.generateKeyPair().getPublic();
    var badSpki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE),
            new org.bouncycastle.asn1.pkcs.RSAPublicKey(
                pub.getModulus(), BigInteger.valueOf(65536)));
    var key = tufKey("rsa", "rsassa-pss-sha256", toPem(badSpki));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierECDSA() throws Exception {
    var key = tufKey("ecdsa", "ecdsa-sha2-nistp256", readResource(EC_PUB_PATH));
    Assertions.assertTrue(Verifiers.newVerifier(key) instanceof EcdsaVerifier);
  }

  @ParameterizedTest
  @CsvSource({
    "ecdsa, secp256r1, ecdsa-sha2-nistp256, SHA256withECDSA, SHA384withECDSA",
    "ecdsa-sha2-nistp256, secp256r1, ecdsa-sha2-nistp256, SHA256withECDSA, SHA384withECDSA",
    "ecdsa, secp384r1, ecdsa-sha2-nistp384, SHA384withECDSA, SHA256withECDSA",
  })
  public void newVerifierECDSA_verifyAndRejectWrongDigest(
      String keyType, String curveName, String scheme, String validAlg, String wrongAlg)
      throws Exception {
    var keyPair = generateEcKeyPair(curveName);
    var verifier = Verifiers.newVerifier(tufKey(keyType, scheme, toPem(keyPair.getPublic())));
    Assertions.assertTrue(verifier instanceof EcdsaVerifier);

    byte[] payload = "ecdsa-test-payload".getBytes(StandardCharsets.UTF_8);
    Assertions.assertTrue(verifier.verify(payload, sign(keyPair, validAlg, payload)));
    Assertions.assertFalse(verifier.verify(payload, sign(keyPair, wrongAlg, payload)));
  }

  @ParameterizedTest
  @CsvSource({
    "secp256r1, ecdsa-sha2-nistp256, SHA256withECDSA",
    "secp384r1, ecdsa-sha2-nistp384, SHA384withECDSA",
  })
  public void newVerifierECDSA_compressedKeysVerify(String curveName, String scheme, String sigAlg)
      throws Exception {
    var keyPair = generateEcKeyPair(curveName);
    var ecPub = (ECPublicKey) keyPair.getPublic();
    var curveOid =
        curveName.equals("secp256r1")
            ? SECObjectIdentifiers.secp256r1
            : SECObjectIdentifiers.secp384r1;
    var bcCurve = ECNamedCurveTable.getParameterSpec(curveName).getCurve();
    byte[] compressedPoint =
        bcCurve.createPoint(ecPub.getW().getAffineX(), ecPub.getW().getAffineY()).getEncoded(true);
    var spki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, curveOid), compressedPoint);

    var verifier = Verifiers.newVerifier(tufKey("ecdsa", scheme, toPem(spki)));
    byte[] payload = "compressed-ec-payload".getBytes(StandardCharsets.UTF_8);
    Assertions.assertTrue(verifier.verify(payload, sign(keyPair, sigAlg, payload)));
  }

  @ParameterizedTest
  @CsvSource({
    "ecdsa-sha2-nistp384, secp384r1, ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp256, secp384r1, ecdsa-sha2-nistp384",
    "ecdsa, secp256r1, ecdsa-sha2-nistp384",
    "ecdsa, secp384r1, ecdsa-sha2-nistp256",
    "ecdsa, secp521r1, ecdsa-sha2-nistp256",
    "ecdsa, secp521r1, ecdsa-sha2-nistp384",
  })
  public void newVerifierECDSA_invalidKeyTypeCurveOrSchemeRejected(
      String keyType, String curveName, String scheme) throws Exception {
    var keyPair = generateEcKeyPair(curveName);
    var key = tufKey(keyType, scheme, toPem(keyPair.getPublic()));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierECDSA_nonNamedOrUnknownCurveParamsRejected() throws Exception {
    var keyPair = generateEcKeyPair("secp384r1");
    byte[] validPoint =
        SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded())
            .getPublicKeyData()
            .getBytes();
    var explicitParams = new X962Parameters(CustomNamedCurves.getByName("secp384r1"));

    List<SubjectPublicKeyInfo> badSpkis =
        List.of(
            new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, explicitParams),
                validPoint),
            new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey), validPoint),
            new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, DERNull.INSTANCE),
                validPoint),
            new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(
                    X9ObjectIdentifiers.id_ecPublicKey, new ASN1ObjectIdentifier("1.2.3.4")),
                validPoint));

    for (SubjectPublicKeyInfo spki : badSpkis) {
      var key = tufKey("ecdsa", "ecdsa-sha2-nistp384", toPem(spki));
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }
  }

  @Test
  public void newVerifierECDSA_malformedEcPointsAndBitStringRejected() throws Exception {
    var p384Alg =
        new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, SECObjectIdentifiers.secp384r1);
    byte[] offCurve = new byte[97];
    offCurve[0] = 0x04;
    offCurve[48] = 0x01;
    offCurve[96] = 0x01;

    // Construct a valid uncompressed P-384 point whose last byte is even (LSB == 0) so that
    // wrapping it in a BIT STRING with padBits = 1 exercises the padBits != 0 guard rather than
    // failing EC point decoding.
    var ecPub = (ECPublicKey) generateEcKeyPair("secp384r1").getPublic();
    var bcCurve = ECNamedCurveTable.getParameterSpec("secp384r1").getCurve();
    var bcPoint = bcCurve.createPoint(ecPub.getW().getAffineX(), ecPub.getW().getAffineY());
    if (ecPub.getW().getAffineY().testBit(0)) {
      bcPoint = bcPoint.negate().normalize();
    }
    byte[] validEvenPoint = bcPoint.getEncoded(false);
    Assertions.assertEquals(0, validEvenPoint[validEvenPoint.length - 1] & 1);
    Assertions.assertTrue(
        Verifiers.newVerifier(
                tufKey(
                    "ecdsa",
                    "ecdsa-sha2-nistp384",
                    toPem(new SubjectPublicKeyInfo(p384Alg, validEvenPoint))))
            instanceof EcdsaVerifier);

    List<SubjectPublicKeyInfo> badPointSpkis =
        List.of(
            new SubjectPublicKeyInfo(p384Alg, new byte[0]),
            new SubjectPublicKeyInfo(p384Alg, new byte[] {0x00}),
            new SubjectPublicKeyInfo(p384Alg, new byte[] {0x04, 0x01, 0x02, 0x03}),
            new SubjectPublicKeyInfo(p384Alg, offCurve));

    for (SubjectPublicKeyInfo spki : badPointSpkis) {
      var key = tufKey("ecdsa", "ecdsa-sha2-nistp384", toPem(spki));
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }

    var nonZeroPadBitsSpki =
        SubjectPublicKeyInfo.getInstance(
            new DERSequence(new ASN1Encodable[] {p384Alg, new DERBitString(validEvenPoint, 1)}));
    var padBitsEx =
        Assertions.assertThrows(
            InvalidKeyException.class,
            () ->
                Verifiers.newVerifier(
                    tufKey("ecdsa", "ecdsa-sha2-nistp384", toPem(nonZeroPadBitsSpki))));
    Assertions.assertNull(padBitsEx.getCause());
  }

  @Test
  public void newVerifier_nonSubjectPublicKeyInfoPemRejected() throws Exception {
    var privateKeyPem = toPem(generateEcKeyPair("secp384r1").getPrivate());
    var key = tufKey("ecdsa", "ecdsa-sha2-nistp384", privateKeyPem);
    var ex = Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    Assertions.assertEquals("Could not parse PEM section into ecdsa public key", ex.getMessage());
    Assertions.assertNull(ex.getCause());
  }

  @Test
  public void newVerifier_malformedAndMultiBlockPemRejected() throws Exception {
    var p384Pem = toPem(generateEcKeyPair("secp384r1").getPublic());
    List<String> badPems =
        List.of(
            "",
            "not a pem",
            p384Pem + p384Pem,
            "-----BEGIN PUBLIC KEY-----\n!!!not-base64!!!\n-----END PUBLIC KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n");

    for (String badPem : badPems) {
      var key = tufKey("ecdsa", "ecdsa-sha2-nistp384", badPem);
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }
  }

  @Test
  public void newVerifier_nullOrMissingPublicKeyValRejected() {
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(null));
    for (var key :
        List.of(
            ImmutableKey.builder()
                .keyType("ecdsa")
                .keyVal(Map.of())
                .scheme("ecdsa-sha2-nistp384")
                .build(),
            ImmutableKey.builder()
                .keyType("rsa")
                .keyVal(Map.of())
                .scheme("rsassa-pss-sha256")
                .build(),
            ImmutableKey.builder().keyType("ed25519").keyVal(Map.of()).scheme("ed25519").build())) {
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }
  }

  @Test
  public void newVerifierECDSA_unsupportedScheme() throws Exception {
    var key = tufKey("ecdsa", "ecdsa-junk", readResource(EC_PUB_PATH));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierECDSA_mismatchedRsaPemKey() throws Exception {
    String rsaPem = readResource(RSA_PUB_PATH);
    for (String scheme : List.of("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384")) {
      var key = tufKey("ecdsa", scheme, rsaPem);
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }
  }

  @Test
  public void newVerifierEd25519() throws Exception {
    var key = tufKey("ed25519", "ed25519", ED25519_PUB_HEX);
    Assertions.assertTrue(Verifiers.newVerifier(key) instanceof Ed25519Verifier);
  }

  @Test
  public void newVerifierEd25519_invalidHexRejected() {
    for (String badHex :
        List.of("abc", "zz" + ED25519_PUB_HEX.substring(2), " " + ED25519_PUB_HEX + " ")) {
      var key = tufKey("ed25519", "ed25519", badHex);
      var ex = Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
      Assertions.assertEquals("Could not parse hex encoded ed25519 public key", ex.getMessage());
    }
    var wrongLengthKey = tufKey("ed25519", "ed25519", "deadbeef");
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(wrongLengthKey));
  }

  @Test
  public void newVerifierEd25519_unsupportedScheme() {
    var key = tufKey("ed25519", "ed25519junk", ED25519_PUB_HEX);
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierMlDsa() throws Exception {
    var key = tufKey("ml-dsa", "ml-dsa-44/1", readResource(MLDSA_PUB_PATH));
    Assertions.assertTrue(Verifiers.newVerifier(key) instanceof MlDsaVerifier);
  }

  @ParameterizedTest
  @CsvSource({
    "ML-DSA-44, ml-dsa-44/1",
    "ML-DSA-65, ml-dsa-65/1",
    "ML-DSA-87, ml-dsa-87/1",
  })
  public void newVerifierMlDsa_verifyAndRejectWrongPayload(String algorithm, String scheme)
      throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    var keyPair = KeyPairGenerator.getInstance(algorithm, "BC").generateKeyPair();
    var verifier = Verifiers.newVerifier(tufKey("ml-dsa", scheme, toPem(keyPair.getPublic())));
    Assertions.assertTrue(verifier instanceof MlDsaVerifier);

    byte[] payload = "ml-dsa-test-payload".getBytes(StandardCharsets.UTF_8);
    var signer = Signature.getInstance("ML-DSA", "BC");
    signer.initSign(keyPair.getPrivate());
    signer.update(new byte[] {0x74, 0x75, 0x66, 0x01});
    signer.update(MessageDigest.getInstance("SHA-512").digest(payload));
    byte[] signature = signer.sign();
    byte[] wrongPayload = "wrong-payload".getBytes(StandardCharsets.UTF_8);
    Assertions.assertTrue(verifier.verify(payload, signature));
    Assertions.assertFalse(verifier.verify(wrongPayload, signature));
  }

  @Test
  public void newVerifierMlDsa_unsupportedScheme() throws Exception {
    var key = tufKey("ml-dsa", "ml-dsa-44/2", readResource(MLDSA_PUB_PATH));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierMlDsa_mismatchedScheme() throws Exception {
    var key = tufKey("ml-dsa", "ml-dsa-65/1", readResource(MLDSA_PUB_PATH));
    Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
  }

  @Test
  public void newVerifierMlDsa_nonAbsentAlgorithmParametersRejected() throws Exception {
    var spki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_44, DERNull.INSTANCE),
            readMlDsaRawPublicKey());
    var key = tufKey("ml-dsa", "ml-dsa-44/1", toPem(spki));
    var ex = Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    Assertions.assertEquals(
        "ML-DSA public key AlgorithmIdentifier parameters must be absent", ex.getMessage());
  }

  @Test
  public void newVerifierMlDsa_asn1WrappedOrWrongLengthKeyRejected() throws Exception {
    var mlDsaAlg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_44);
    byte[] rawKey = readMlDsaRawPublicKey();
    var rho = new DEROctetString(Arrays.copyOfRange(rawKey, 0, 32));
    var t1 = new DEROctetString(Arrays.copyOfRange(rawKey, 32, rawKey.length));
    var shortField = new DEROctetString(new byte[] {0x01});

    List<byte[]> badKeys =
        List.of(
            new DEROctetString(rawKey).getEncoded(),
            new DERSequence(new ASN1Encodable[] {rho, t1}).getEncoded(),
            new DERSequence(new ASN1Encodable[] {shortField, shortField}).getEncoded(),
            Arrays.copyOf(rawKey, rawKey.length - 1),
            Arrays.copyOf(rawKey, rawKey.length + 1));

    for (byte[] badKey : badKeys) {
      var key = tufKey("ml-dsa", "ml-dsa-44/1", toPem(new SubjectPublicKeyInfo(mlDsaAlg, badKey)));
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }
  }

  @Test
  public void newVerifierMlDsa_mismatchedPemKey() throws Exception {
    var hashMlDsaSpki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512),
            readMlDsaRawPublicKey());
    for (String pem :
        List.of(readResource(EC_PUB_PATH), readResource(RSA_PUB_PATH), toPem(hashMlDsaSpki))) {
      var key = tufKey("ml-dsa", "ml-dsa-44/1", pem);
      Assertions.assertThrows(InvalidKeyException.class, () -> Verifiers.newVerifier(key));
    }
  }

  private static Key tufKey(String keyType, String scheme, String publicKey) {
    return ImmutableKey.builder()
        .keyType(keyType)
        .keyVal(Map.of("public", publicKey))
        .scheme(scheme)
        .build();
  }

  private static String readResource(String path) throws Exception {
    return Resources.toString(Resources.getResource(path), StandardCharsets.UTF_8);
  }

  private static byte[] readMlDsaRawPublicKey() throws Exception {
    try (var pemParser = new PEMParser(new StringReader(readResource(MLDSA_PUB_PATH)))) {
      return ((SubjectPublicKeyInfo) pemParser.readObject()).getPublicKeyData().getOctets();
    }
  }

  private static KeyPair generateEcKeyPair(String curveName) throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
    keyGen.initialize(new ECGenParameterSpec(curveName));
    return keyGen.generateKeyPair();
  }

  private static byte[] sign(KeyPair keyPair, String algorithm, byte[] payload) throws Exception {
    Signature signer = Signature.getInstance(algorithm);
    signer.initSign(keyPair.getPrivate());
    signer.update(payload);
    return signer.sign();
  }

  private static String toPem(Object obj) throws Exception {
    StringWriter sw = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(sw)) {
      writer.writeObject(obj);
    }
    return sw.toString();
  }
}
