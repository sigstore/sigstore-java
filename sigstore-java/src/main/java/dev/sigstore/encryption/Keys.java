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
package dev.sigstore.encryption;

import java.io.IOException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** For internal use. Key related utility functions. */
public class Keys {

  static {
    Security.addProvider(new BouncyCastleProvider());
  }

  /**
   * Takes a PKIX DER formatted ECDSA public key in bytes and constructs a {@code PublicKey} with
   * it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid
   */
  public static PublicKey parseEcdsa(byte[] contents) throws InvalidKeySpecException {
    return parse(contents, "ECDSA");
  }

  /**
   * Takes a PKIX DER formatted ECDSA P-256 public key in bytes, validates its named curve SPKI
   * structure, and constructs a {@code PublicKey} with it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid or not a named P-256 key
   */
  public static PublicKey parseEcdsaP256(byte[] contents) throws InvalidKeySpecException {
    return parseNamedCurveEcdsa(contents, SECObjectIdentifiers.secp256r1);
  }

  /**
   * Takes a PKIX DER formatted ECDSA P-384 public key in bytes, validates its named curve SPKI
   * structure, and constructs a {@code PublicKey} with it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid or not a named P-384 key
   */
  public static PublicKey parseEcdsaP384(byte[] contents) throws InvalidKeySpecException {
    return parseNamedCurveEcdsa(contents, SECObjectIdentifiers.secp384r1);
  }

  /**
   * Takes a PKIX DER formatted ECDSA P-521 public key in bytes, validates its named curve SPKI
   * structure, and constructs a {@code PublicKey} with it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid or not a named P-521 key
   */
  public static PublicKey parseEcdsaP521(byte[] contents) throws InvalidKeySpecException {
    return parseNamedCurveEcdsa(contents, SECObjectIdentifiers.secp521r1);
  }

  private static PublicKey parseNamedCurveEcdsa(
      byte[] contents, ASN1ObjectIdentifier expectedCurveOid) throws InvalidKeySpecException {
    SubjectPublicKeyInfo spki;
    byte[] derEncoded;
    try {
      ASN1Primitive asn1 = ASN1Primitive.fromByteArray(contents);
      if (!(asn1 instanceof ASN1Sequence)) {
        throw new InvalidKeySpecException("ECDSA public key is not a valid ASN.1 sequence");
      }
      spki = SubjectPublicKeyInfo.getInstance(asn1);
      derEncoded = spki.getEncoded(ASN1Encoding.DER);
    } catch (IOException
        | IllegalArgumentException
        | IllegalStateException
        | ClassCastException
        | NullPointerException
        | ArrayIndexOutOfBoundsException e) {
      throw new InvalidKeySpecException("Failed to parse ECDSA SubjectPublicKeyInfo", e);
    }
    if (!Arrays.equals(derEncoded, contents)) {
      throw new InvalidKeySpecException("ECDSA SubjectPublicKeyInfo must be DER encoded");
    }
    var algId = spki.getAlgorithm();
    var keyData = spki.getPublicKeyData();
    if (algId == null
        || keyData == null
        || keyData.getPadBits() != 0
        || keyData.getOctets().length == 0
        || !X9ObjectIdentifiers.id_ecPublicKey.equals(algId.getAlgorithm())) {
      throw new InvalidKeySpecException("Invalid ECDSA SubjectPublicKeyInfo structure");
    }
    byte pointForm = keyData.getOctets()[0];
    if (pointForm != 0x04 && pointForm != 0x02 && pointForm != 0x03) {
      throw new InvalidKeySpecException("Unsupported ECDSA public key point encoding");
    }
    var algParams = algId.getParameters();
    if (!(algParams instanceof ASN1ObjectIdentifier)) {
      throw new InvalidKeySpecException("ECDSA public key must use named curve parameters");
    }
    if (!expectedCurveOid.equals(algParams)) {
      throw new InvalidKeySpecException(
          "ECDSA public key curve OID "
              + algParams
              + " does not match expected curve OID "
              + expectedCurveOid);
    }
    return parseEcdsa(contents);
  }

  /**
   * Takes a PKIX DER formatted Ed25519 public key in bytes and constructs a {@code PublicKey} with
   * it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid
   */
  public static PublicKey parseEd25519(byte[] contents) throws InvalidKeySpecException {
    return parse(contents, "Ed25519");
  }

  /**
   * Takes a PKIX DER formatted RSA public key in bytes and constructs a {@code PublicKey} with it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid
   */
  public static PublicKey parseRsa(byte[] contents) throws InvalidKeySpecException {
    return parse(contents, "RSA");
  }

  /**
   * Takes a PKCS1 DER formatted RSA public key in bytes and constructs a {@code PublicKey} with it.
   *
   * @param contents the public key bytes
   * @return a PublicKey object
   * @throws InvalidKeySpecException if the public key material is invalid
   */
  public static PublicKey parseRsaPkcs1(byte[] contents) throws InvalidKeySpecException {
    try {
      ASN1Sequence sequence = ASN1Sequence.getInstance(contents);
      ASN1Integer modulus = ASN1Integer.getInstance(sequence.getObjectAt(0));
      ASN1Integer exponent = ASN1Integer.getInstance(sequence.getObjectAt(1));
      RSAPublicKeySpec keySpec =
          new RSAPublicKeySpec(modulus.getPositiveValue(), exponent.getPositiveValue());
      KeyFactory factory = KeyFactory.getInstance("RSA", "BC");
      return factory.generatePublic(keySpec);
    } catch (IllegalArgumentException
        | IllegalStateException
        | NullPointerException
        | ArrayIndexOutOfBoundsException e) {
      throw new InvalidKeySpecException("Failed to parse pkcs1 rsa key", e);
    } catch (NoSuchProviderException | NoSuchAlgorithmException e) {
      throw new RuntimeException(e);
    }
  }

  private static PublicKey parse(byte[] contents, String type) throws InvalidKeySpecException {
    try {
      var keySpec = new X509EncodedKeySpec(contents);
      var factory = KeyFactory.getInstance(type, BouncyCastleProvider.PROVIDER_NAME);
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
