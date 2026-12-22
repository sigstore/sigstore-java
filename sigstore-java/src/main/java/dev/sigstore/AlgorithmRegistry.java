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
package dev.sigstore;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.sec.SECNamedCurves;

public class AlgorithmRegistry {

  static final List<HashAlgorithm> DSSE_SUBJECT_ALGORITHMS =
      List.of(HashAlgorithm.SHA2_256, HashAlgorithm.SHA2_384, HashAlgorithm.SHA2_512);

  // Curve domain parameters keyed by order to match NIST curves without accepting forged curves
  // that happen to share an order.
  private static final Map<BigInteger, Map.Entry<ECParameterSpec, SigningAlgorithm>> ECDSA_CURVES =
      Map.ofEntries(
          curveEntry("secp256r1", SigningAlgorithm.PKIX_ECDSA_P256_SHA_256),
          curveEntry("secp384r1", SigningAlgorithm.PKIX_ECDSA_P384_SHA_384),
          curveEntry("secp521r1", SigningAlgorithm.PKIX_ECDSA_P521_SHA_512));

  private static Map.Entry<BigInteger, Map.Entry<ECParameterSpec, SigningAlgorithm>> curveEntry(
      String curveName, SigningAlgorithm algorithm) {
    var x9 = SECNamedCurves.getByName(curveName);
    if (x9 == null) {
      throw new IllegalStateException("Unknown EC curve: " + curveName);
    }
    var curve = x9.getCurve();
    var field = new ECFieldFp(curve.getField().getCharacteristic());
    var ellipticCurve =
        new EllipticCurve(field, curve.getA().toBigInteger(), curve.getB().toBigInteger());
    var g = x9.getG().normalize();
    var generator =
        new ECPoint(g.getAffineXCoord().toBigInteger(), g.getAffineYCoord().toBigInteger());
    var spec = new ECParameterSpec(ellipticCurve, generator, x9.getN(), x9.getH().intValueExact());
    return Map.entry(spec.getOrder(), Map.entry(spec, algorithm));
  }

  private static boolean matchesCurve(ECParameterSpec actual, ECParameterSpec expected) {
    // Keep expected as the equals() receiver so custom/forged subclasses cannot spoof matches
    // (including order, since Map lookup calls equals() on the lookup key).
    return actual.getCofactor() == expected.getCofactor()
        && expected.getOrder().equals(actual.getOrder())
        && expected.getCurve().equals(actual.getCurve())
        && expected.getGenerator().equals(actual.getGenerator());
  }

  /**
   * Determine the signing algorithm based on the public key.
   *
   * @param publicKey the public key
   * @return the signing algorithm
   * @throws UnsupportedAlgorithmException if the key algorithm or curve is not supported
   * @throws IllegalStateException if the public key cannot be converted into a known type
   */
  public static SigningAlgorithm getSigningAlgorithm(PublicKey publicKey)
      throws UnsupportedAlgorithmException {
    String algorithm = publicKey.getAlgorithm();
    if ("RSA".equals(algorithm)) {
      if (publicKey instanceof RSAPublicKey) {
        var rsaKey = (RSAPublicKey) publicKey;
        int bitLength = rsaKey.getModulus().bitLength();
        if (bitLength == 2048) {
          return SigningAlgorithm.PKIX_RSA_PKCS1V15_2048_SHA256;
        } else if (bitLength == 3072) {
          return SigningAlgorithm.PKIX_RSA_PKCS1V15_3072_SHA256;
        } else if (bitLength == 4096) {
          return SigningAlgorithm.PKIX_RSA_PKCS1V15_4096_SHA256;
        }
        throw new UnsupportedAlgorithmException("Unsupported RSA bit length: " + bitLength);
      }
      throw new IllegalStateException("RSA key must be an instance of RSAPublicKey");
    }
    if ("EC".equals(algorithm) || "ECDSA".equals(algorithm)) {
      if (publicKey instanceof ECPublicKey) {
        var ecKey = (ECPublicKey) publicKey;
        var params = ecKey.getParams();
        if (params == null) {
          throw new UnsupportedAlgorithmException("EC key is missing curve parameters");
        }
        var order = params.getOrder();
        if (order == null) {
          throw new UnsupportedAlgorithmException("EC key is missing curve order");
        }
        var curveEntry = ECDSA_CURVES.get(order);
        if (curveEntry == null) {
          throw new UnsupportedAlgorithmException("Unsupported EC key with order: " + order);
        }
        if (!matchesCurve(params, curveEntry.getKey())) {
          throw new UnsupportedAlgorithmException("Unsupported EC curve parameters");
        }
        return curveEntry.getValue();
      }
      throw new IllegalStateException("EC/ECDSA key must be an instance of ECPublicKey");
    }
    throw new UnsupportedAlgorithmException("Unsupported key algorithm: " + algorithm);
  }

  public enum SigningAlgorithm {
    PKIX_RSA_PKCS1V15_2048_SHA256(HashAlgorithm.SHA2_256),
    PKIX_RSA_PKCS1V15_3072_SHA256(HashAlgorithm.SHA2_256),
    PKIX_RSA_PKCS1V15_4096_SHA256(HashAlgorithm.SHA2_256),

    // ECDSA
    PKIX_ECDSA_P256_SHA_256(HashAlgorithm.SHA2_256),
    PKIX_ECDSA_P384_SHA_384(HashAlgorithm.SHA2_384),
    PKIX_ECDSA_P521_SHA_512(HashAlgorithm.SHA2_512);

    private final HashAlgorithm hashAlgorithm;

    SigningAlgorithm(HashAlgorithm hashAlgorithm) {
      this.hashAlgorithm = hashAlgorithm;
    }

    public HashAlgorithm getHashAlgorithm() {
      return hashAlgorithm;
    }
  }

  public enum HashAlgorithm {
    SHA2_256("SHA256", "sha256", 32),
    SHA2_384("SHA384", "sha384", 48),
    SHA2_512("SHA512", "sha512", 64);

    private final String name;
    private final String lowercase;
    private final int length;

    HashAlgorithm(String name, String lowercase, int length) {
      this.name = name;
      this.lowercase = lowercase;
      this.length = length;
    }

    public String toString() {
      return name;
    }

    public String toLowercaseString() {
      return lowercase;
    }

    public int getLength() {
      return length;
    }
  }
}
