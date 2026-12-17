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
package dev.sigstore.tuf.encryption;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class MlDsaVerifierTest {

  private static final byte[] CONTENT = "abcdef".getBytes(StandardCharsets.UTF_8);
  private static final byte[] PREFIX = {0x74, 0x75, 0x66, 0x01};

  @BeforeAll
  static void registerProvider() {
    Security.addProvider(new BouncyCastleProvider());
  }

  @Test
  public void testVerify_MlDsa() throws Exception {
    var keyPair = genKeyPair();
    var signature = genSignature(keyPair);
    var verifier = new MlDsaVerifier(keyPair.getPublic());
    Assertions.assertTrue(verifier.verify(CONTENT, signature));
  }

  @Test
  public void testVerify_MlDsa_rejectsEmptyAndCorruptedSignature() throws Exception {
    var keyPair = genKeyPair();
    var verifier = new MlDsaVerifier(keyPair.getPublic());

    Assertions.assertFalse(verifier.verify(CONTENT, new byte[0]));

    var corrupted = genSignature(keyPair);
    corrupted[corrupted.length - 1] ^= 0x01;
    Assertions.assertFalse(verifier.verify(CONTENT, corrupted));
  }

  @Test
  public void testVerify_MlDsa_rejectsMissingPrefixAndNonEmptyContext() throws Exception {
    var keyPair = genKeyPair();
    var verifier = new MlDsaVerifier(keyPair.getPublic());

    var noPrefix = genSignature(keyPair, "ML-DSA", null, digest());
    Assertions.assertFalse(verifier.verify(CONTENT, noPrefix));

    var context = new ContextParameterSpec("tuf".getBytes(StandardCharsets.UTF_8));
    var withContext = genSignature(keyPair, "ML-DSA", context, PREFIX, digest());
    Assertions.assertFalse(verifier.verify(CONTENT, withContext));
  }

  @Test
  public void testVerify_MlDsa_rejectsHashMlDsaSignature() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("ML-DSA-44-WITH-SHA512", "BC");
    var hashKeyPair = kpGen.generateKeyPair();
    var signature = genSignature(hashKeyPair, "ML-DSA-44-WITH-SHA512", null, PREFIX, digest());

    // use the HashML-DSA key bytes as an ML-DSA-44 key
    byte[] rawKey =
        SubjectPublicKeyInfo.getInstance(hashKeyPair.getPublic().getEncoded())
            .getPublicKeyData()
            .getOctets();
    var publicKey =
        KeyFactory.getInstance("ML-DSA", "BC")
            .generatePublic(new MLDSAPublicKeySpec(MLDSAParameterSpec.ml_dsa_44, rawKey));
    var verifier = new MlDsaVerifier(publicKey);
    Assertions.assertFalse(verifier.verify(CONTENT, signature));
  }

  private KeyPair genKeyPair() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("ML-DSA-44", "BC");
    return kpGen.generateKeyPair();
  }

  private byte[] genSignature(KeyPair keyPair) throws Exception {
    return genSignature(keyPair, "ML-DSA", null, PREFIX, digest());
  }

  private byte[] genSignature(
      KeyPair keyPair, String algorithm, ContextParameterSpec context, byte[]... message)
      throws Exception {
    Signature signature = Signature.getInstance(algorithm, "BC");
    signature.initSign(keyPair.getPrivate());
    if (context != null) {
      signature.setParameter(context);
    }
    for (byte[] part : message) {
      signature.update(part);
    }
    return signature.sign();
  }

  private byte[] digest() throws Exception {
    return MessageDigest.getInstance("SHA-512").digest(CONTENT);
  }
}
