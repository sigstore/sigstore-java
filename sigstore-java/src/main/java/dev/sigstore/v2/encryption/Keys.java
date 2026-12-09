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
package dev.sigstore.v2.encryption;

import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** For internal use. Key related utility functions. */
public class Keys {

  static {
    Security.addProvider(new BouncyCastleProvider());
  }

  /**
   * Takes a PKIX DER formatted ML-DSA-44 public key in bytes and constructs a {@code PublicKey}
   * with it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid
   */
  public static PublicKey parseMlDsa44(byte[] contents) throws InvalidKeySpecException {
    try {
      var keySpec = new X509EncodedKeySpec(contents);
      var factory = KeyFactory.getInstance("ML-DSA-44", BouncyCastleProvider.PROVIDER_NAME);
      return factory.generatePublic(keySpec);
    } catch (IllegalArgumentException
        | IllegalStateException
        | NullPointerException
        | ArrayIndexOutOfBoundsException e) {
      throw new InvalidKeySpecException(e);
    } catch (NoSuchProviderException | NoSuchAlgorithmException e) {
      throw new RuntimeException(e);
    }
  }
}
