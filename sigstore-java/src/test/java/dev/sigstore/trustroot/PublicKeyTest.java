/*
 * Copyright 2025 The Sigstore Authors.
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
package dev.sigstore.trustroot;

import static org.junit.jupiter.api.Assertions.*;

import dev.sigstore.AlgorithmRegistry;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.time.Instant;
import java.util.Arrays;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Base64;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class PublicKeyTest {

  @Test
  void toJavaPublicKey_edsa() throws Exception {
    var pk =
        makeKey(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDODRU688UYGuy54mNUlaEBiQdTE9nYLr0lg6RXowI/QV/RE1azBn4Eg5/2uTOMbhB1/gfcHzijzFi9Tk+g1Prg==",
            "PKIX_ECDSA_P256_SHA_256");
    var javaKey = pk.toJavaPublicKey();
    Assertions.assertEquals("ECDSA", javaKey.getAlgorithm());
    Assertions.assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P256_SHA_256,
        AlgorithmRegistry.getSigningAlgorithm(javaKey));
  }

  @Test
  void toJavaPublicKey_ecdsaP384() throws Exception {
    var pk = makeKey(generateEcKeyEncoded("secp384r1"), "PKIX_ECDSA_P384_SHA_384");
    var javaKey = pk.toJavaPublicKey();
    Assertions.assertEquals("ECDSA", javaKey.getAlgorithm());
    Assertions.assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P384_SHA_384,
        AlgorithmRegistry.getSigningAlgorithm(javaKey));
  }

  @Test
  void toJavaPublicKey_ecdsaP521() throws Exception {
    var pk = makeKey(generateEcKeyEncoded("secp521r1"), "PKIX_ECDSA_P521_SHA_512");
    var javaKey = pk.toJavaPublicKey();
    Assertions.assertEquals("ECDSA", javaKey.getAlgorithm());
    Assertions.assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P521_SHA_512,
        AlgorithmRegistry.getSigningAlgorithm(javaKey));
  }

  @ParameterizedTest
  @CsvSource({
    "secp256r1, PKIX_ECDSA_P384_SHA_384",
    "secp256r1, PKIX_ECDSA_P521_SHA_512",
    "secp384r1, PKIX_ECDSA_P256_SHA_256",
    "secp384r1, PKIX_ECDSA_P521_SHA_512",
    "secp521r1, PKIX_ECDSA_P256_SHA_256",
    "secp521r1, PKIX_ECDSA_P384_SHA_384"
  })
  void toJavaPublicKey_ecdsaCurveMismatch(String curveName, String keyDetails) throws Exception {
    var pk = makeKey(generateEcKeyEncoded(curveName), keyDetails);
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_ecdsaUnsupportedCurve() throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
    kpg.initialize(new ECGenParameterSpec("secp256k1"));
    var pk = makeKey(kpg.generateKeyPair().getPublic().getEncoded(), "PKIX_ECDSA_P256_SHA_256");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_ecdsaExplicitCurveRejected() throws Exception {
    byte[] namedSpkiBytes = generateEcKeyEncoded("secp384r1");
    SubjectPublicKeyInfo namedSpki = SubjectPublicKeyInfo.getInstance(namedSpkiBytes);
    X9ECParameters ecParams = SECNamedCurves.getByName("secp384r1");
    SubjectPublicKeyInfo explicitSpki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, ecParams),
            namedSpki.getPublicKeyData().getOctets());
    var pk = makeKey(explicitSpki.getEncoded(), "PKIX_ECDSA_P384_SHA_384");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_ecdsaNonEcAlgorithmRejected() {
    var pk =
        makeKey(
            "MCowBQYDK2VwAyEAPn+AREHoBaZ7wgS1zBqpxmLSGnyhxXj4lFxSdWVB8o8=",
            "PKIX_ECDSA_P384_SHA_384");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_ecdsaTrailingBytesRejected() throws Exception {
    byte[] validSpki = generateEcKeyEncoded("secp384r1");
    byte[] withTrailingByte = Arrays.copyOf(validSpki, validSpki.length + 1);
    var pk = makeKey(withTrailingByte, "PKIX_ECDSA_P384_SHA_384");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_ecdsaNonZeroPadBitsRejected() throws Exception {
    // Find a valid P-384 public key whose point encoding ends in an even byte so DERBitString
    // with padBits=1 is canonical DER and specifically triggers the padBits != 0 check.
    SubjectPublicKeyInfo validSpki = null;
    byte[] octets = null;
    for (int i = 0; i < 64; i++) {
      SubjectPublicKeyInfo candidate =
          SubjectPublicKeyInfo.getInstance(generateEcKeyEncoded("secp384r1"));
      byte[] candidateOctets = candidate.getPublicKeyData().getOctets();
      if ((candidateOctets[candidateOctets.length - 1] & 1) == 0) {
        validSpki = candidate;
        octets = candidateOctets;
        break;
      }
    }
    Assertions.assertNotNull(validSpki, "Failed to generate an even-ending P-384 public key");
    SubjectPublicKeyInfo badPadBits =
        new SubjectPublicKeyInfo(validSpki.getAlgorithm(), new DERBitString(octets, 1));
    var pk = makeKey(badPadBits.getEncoded(), "PKIX_ECDSA_P384_SHA_384");
    var ex = Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
    Assertions.assertEquals("Invalid ECDSA SubjectPublicKeyInfo structure", ex.getMessage());
    Assertions.assertNull(ex.getCause());
  }

  @ParameterizedTest
  @ValueSource(strings = {"PKIX_ECDSA_P384_SHA_256", "PKIX_ECDSA_P521_SHA_256", "UNKNOWN"})
  void toJavaPublicKey_unsupportedKeyDetails(String keyDetails) throws Exception {
    var pk = makeKey(generateEcKeyEncoded("secp384r1"), keyDetails);
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_edsaFail() {
    var pk = makeKey("eA==", "PKIX_ECDSA_P256_SHA_256");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_ed25519() throws Exception {
    var pk =
        makeKey("MCowBQYDK2VwAyEAPn+AREHoBaZ7wgS1zBqpxmLSGnyhxXj4lFxSdWVB8o8=", "PKIX_ED25519");
    Assertions.assertEquals("Ed25519", pk.toJavaPublicKey().getAlgorithm());
  }

  @Test
  void toJavaPublicKey_ed25519Fail() {
    var pk = makeKey("eA==", "PKIX_ED25519");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  @Test
  void toJavaPublicKey_rsa() throws Exception {
    var pk =
        makeKey(
            "MIICCgKCAgEA27A2MPQXm0I0v7/Ly5BIauDjRZF5Jor9vU+QheoE2UIIsZHcyYq3slHzSSHy2lLj1ZD2d91CtJ492ZXqnBmsr4TwZ9jQ05tW2mGIRI8u2DqN8LpuNYZGz/f9SZrjhQQmUttqWmtu3UoLfKz6NbNXUnoo+NhZFcFRLXJ8VporVhuiAmL7zqT53cXR3yQfFPCUDeGnRksnlhVIAJc3AHZZSHQJ8DEXMhh35TVv2nYhTI3rID7GwjXXw4ocz7RGDD37ky6p39Tl5NB71gT1eSqhZhGHEYHIPXraEBd5+3w9qIuLWlp5Ej/K6Mu4ELioXKCUimCbwy+Cs8UhHFlqcyg4AysOHJwIadXIa8LsY51jnVSGrGOEBZevopmQPNPtyfFY3dmXSS+6Z3RD2Gd6oDnNGJzpSyEk410Ag5uvNDfYzJLCWX9tU8lIxNwdFYmIwpd89HijyRyoGnoJ3entd63cvKfuuix5r+GHyKp1Xm1L5j5AWM6P+z0xigwkiXnt+adexAl1J9wdDxv/pUFEESRF4DG8DFGVtbdH6aR1A5/vD4krO4tC1QYUSeyL5Mvsw8WRqIFHcXtgybtxylljvNcGMV1KXQC8UFDmpGZVDSHx6v3e/BHMrZ7gjoCCfVMZ/cFcQi0W2AIHPYEMH/C95J2r4XbHMRdYXpovpOoT5Ca78gsCAwEAAQ==",
            "PKCS1_RSA_PKCS1V5");
    Assertions.assertEquals("RSA", pk.toJavaPublicKey().getAlgorithm());
  }

  @Test
  void toJavaPublicKey_rsaFail() {
    var pk = makeKey("eA==", "PKCS1_RSA_PKCS1V5");
    Assertions.assertThrows(InvalidKeySpecException.class, pk::toJavaPublicKey);
  }

  static byte[] generateEcKeyEncoded(String curveName) throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec(curveName));
    return kpg.generateKeyPair().getPublic().getEncoded();
  }

  static PublicKey makeKey(String b64, String keyDetails) {
    return makeKey(Base64.decode(b64), keyDetails);
  }

  static PublicKey makeKey(byte[] rawBytes, String keyDetails) {
    return ImmutablePublicKey.builder()
        .rawBytes(rawBytes)
        .keyDetails(keyDetails)
        .validFor(ImmutableValidFor.builder().start(Instant.now()).build())
        .build();
  }
}
