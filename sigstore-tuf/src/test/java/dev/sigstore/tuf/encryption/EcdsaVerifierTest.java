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

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EcdsaVerifierTest {

  private static final byte[] CONTENT = "abcdef".getBytes(StandardCharsets.UTF_8);

  @BeforeAll
  static void registerProvider() {
    Security.addProvider(new BouncyCastleProvider());
  }

  @ParameterizedTest
  @CsvSource({
    "EC, secp256r1, SHA256withECDSA",
    "ECDSA, secp256r1, SHA256withECDSA",
    "EC, secp384r1, SHA384withECDSA",
    "ECDSA, secp384r1, SHA384withECDSA",
  })
  public void testVerify_ECDSA(String keyAlg, String curveName, String sigAlg) throws Exception {
    var keyPair = genKeyPair(keyAlg, curveName);
    var signature = genSignature(keyPair, sigAlg);
    var verifier = new EcdsaVerifier(keyPair.getPublic(), sigAlg);
    Assertions.assertTrue(verifier.verify(CONTENT, signature));
  }

  @ParameterizedTest
  @CsvSource({
    "secp256r1, SHA256withECDSA, SHA384withECDSA",
    "secp384r1, SHA384withECDSA, SHA256withECDSA",
  })
  public void testVerify_ECDSA_rejectsWrongDigestAndCorruptedSignature(
      String curveName, String verifierAlg, String wrongSignAlg) throws Exception {
    var keyPair = genKeyPair("EC", curveName);
    var verifier = new EcdsaVerifier(keyPair.getPublic(), verifierAlg);

    Assertions.assertFalse(verifier.verify(CONTENT, genSignature(keyPair, wrongSignAlg)));

    var corrupted = genSignature(keyPair, verifierAlg);
    corrupted[corrupted.length - 1] ^= 0x01;
    Assertions.assertFalse(verifier.verify(CONTENT, corrupted));
  }

  private static KeyPair genKeyPair(String algorithm, String curveName) throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance(algorithm);
    keyGen.initialize(new ECGenParameterSpec(curveName));
    return keyGen.generateKeyPair();
  }

  private static byte[] genSignature(KeyPair keyPair, String algorithm) throws Exception {
    Signature signature = Signature.getInstance(algorithm);
    signature.initSign(keyPair.getPrivate());
    signature.update(CONTENT);
    return signature.sign();
  }
}
