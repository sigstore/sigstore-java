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

import dev.sigstore.tuf.model.Key;
import java.io.IOException;
import java.io.StringReader;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMException;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.util.encoders.DecoderException;
import org.bouncycastle.util.encoders.Hex;

public class Verifiers {

  static {
    Security.addProvider(new BouncyCastleProvider());
  }

  @FunctionalInterface
  public interface Supplier {
    Verifier newVerifier(Key key) throws IOException, InvalidKeyException;
  }

  public static Verifier newVerifier(Key key) throws IOException, InvalidKeyException {
    if (key == null) {
      throw new InvalidKeyException("TUF key must not be null");
    }
    var keyType = key.getKeyType();
    var scheme = key.getScheme();
    if ("rsa".equals(keyType) && "rsassa-pss-sha256".equals(scheme)) {
      return new RsaPssVerifier(parseRsaPublicKey(key));
    }
    // Legacy keytype "ecdsa-sha2-nistp256" is accepted only for ecdsa-sha2-nistp256.
    if (isEcdsaP256KeyType(keyType) && "ecdsa-sha2-nistp256".equals(scheme)) {
      return new EcdsaVerifier(
          parseEcdsaPublicKey(key, SECObjectIdentifiers.secp256r1), "SHA256withECDSA");
    }
    if ("ecdsa".equals(keyType) && "ecdsa-sha2-nistp384".equals(scheme)) {
      return new EcdsaVerifier(
          parseEcdsaPublicKey(key, SECObjectIdentifiers.secp384r1), "SHA384withECDSA");
    }
    if ("ed25519".equals(keyType) && "ed25519".equals(scheme)) {
      return new Ed25519Verifier(parseEd25519PublicKey(key));
    }
    if ("ml-dsa".equals(keyType) && "ml-dsa-44/1".equals(scheme)) {
      return new MlDsaVerifier(
          parseMlDsaPublicKey(
              key, NISTObjectIdentifiers.id_ml_dsa_44, MLDSAParameterSpec.ml_dsa_44));
    }
    if ("ml-dsa".equals(keyType) && "ml-dsa-65/1".equals(scheme)) {
      return new MlDsaVerifier(
          parseMlDsaPublicKey(
              key, NISTObjectIdentifiers.id_ml_dsa_65, MLDSAParameterSpec.ml_dsa_65));
    }
    if ("ml-dsa".equals(keyType) && "ml-dsa-87/1".equals(scheme)) {
      return new MlDsaVerifier(
          parseMlDsaPublicKey(
              key, NISTObjectIdentifiers.id_ml_dsa_87, MLDSAParameterSpec.ml_dsa_87));
    }
    throw new InvalidKeyException(
        "Unsupported tuf key type and scheme combination: " + keyType + "/" + scheme);
  }

  private static PublicKey parseRsaPublicKey(Key key) throws InvalidKeyException {
    var keyType = key.getKeyType();
    var spki = parsePemSubjectPublicKeyInfo(getPublicKeyVal(key), keyType);
    var algOid = spki.getAlgorithm().getAlgorithm();
    if (!PKCSObjectIdentifiers.rsaEncryption.equals(algOid)
        && !PKCSObjectIdentifiers.id_RSASSA_PSS.equals(algOid)) {
      throw new InvalidKeyException("Could not parse PEM section into " + keyType + " public key");
    }
    return convertToPublicKey(spki, keyType);
  }

  private static PublicKey parseEcdsaPublicKey(Key key, ASN1ObjectIdentifier expectedCurveOid)
      throws InvalidKeyException {
    var keyType = key.getKeyType();
    var spki = parsePemSubjectPublicKeyInfo(getPublicKeyVal(key), keyType);
    var algId = spki.getAlgorithm();
    if (!X9ObjectIdentifiers.id_ecPublicKey.equals(algId.getAlgorithm())) {
      throw new InvalidKeyException("Could not parse PEM section into " + keyType + " public key");
    }
    var algParams = algId.getParameters();
    if (!(algParams instanceof ASN1ObjectIdentifier)) {
      throw new InvalidKeyException("tuf " + keyType + " keys must use named EC curve parameters");
    }
    if (!expectedCurveOid.equals(algParams)) {
      throw new InvalidKeyException(
          "EC public key curve OID "
              + algParams
              + " does not match expected curve OID "
              + expectedCurveOid
              + " for scheme "
              + key.getScheme());
    }
    return convertToPublicKey(spki, keyType);
  }

  // tuf allows raw keys only for ed25519 (non PEM):
  // https://github.com/theupdateframework/specification/blob/c51875f445d8a57efca9dadfbd5dbdece06d87e6/tuf-spec.md#key-objects--file-formats-keys
  private static PublicKey parseEd25519PublicKey(Key key) throws InvalidKeyException {
    byte[] keyContents;
    try {
      keyContents = Hex.decodeStrict(getPublicKeyVal(key));
    } catch (DecoderException e) {
      throw new InvalidKeyException("Could not parse hex encoded ed25519 public key", e);
    }
    var spki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), keyContents);
    return convertToPublicKey(spki, key.getKeyType());
  }

  private static PublicKey parseMlDsaPublicKey(
      Key key, ASN1ObjectIdentifier expectedAlgOid, MLDSAParameterSpec paramSpec)
      throws InvalidKeyException {
    var keyType = key.getKeyType();
    var spki = parsePemSubjectPublicKeyInfo(getPublicKeyVal(key), keyType);
    var algOid = spki.getAlgorithm().getAlgorithm();
    if (!expectedAlgOid.equals(algOid)) {
      throw new InvalidKeyException(
          "ML-DSA public key algorithm OID "
              + algOid
              + " does not match expected algorithm OID "
              + expectedAlgOid
              + " for scheme "
              + key.getScheme());
    }
    if (spki.getAlgorithm().getParameters() != null) {
      throw new InvalidKeyException(
          "ML-DSA public key AlgorithmIdentifier parameters must be absent");
    }
    try {
      return KeyFactory.getInstance("ML-DSA", BouncyCastleProvider.PROVIDER_NAME)
          .generatePublic(new MLDSAPublicKeySpec(paramSpec, spki.getPublicKeyData().getOctets()));
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new InvalidKeyException("Could not convert " + keyType + " public key", e);
    }
  }

  private static String getPublicKeyVal(Key key) throws InvalidKeyException {
    var keyVal = key.getKeyVal();
    var publicVal = keyVal != null ? keyVal.get("public") : null;
    if (publicVal == null) {
      throw new InvalidKeyException("tuf " + key.getKeyType() + " key is missing 'public' keyval");
    }
    return publicVal;
  }

  private static SubjectPublicKeyInfo parsePemSubjectPublicKeyInfo(String pem, String keyType)
      throws InvalidKeyException {
    try (PEMParser pemParser = new PEMParser(new StringReader(pem))) {
      var keyObj = pemParser.readObject();
      if (keyObj == null || pemParser.readPemObject() != null) {
        throw new InvalidKeyException(
            "tuf " + keyType + " keys must be a single PEM encoded section");
      }
      if (!(keyObj instanceof SubjectPublicKeyInfo)) {
        throw new InvalidKeyException(
            "Could not parse PEM section into " + keyType + " public key");
      }
      var spki = (SubjectPublicKeyInfo) keyObj;
      var keyData = spki.getPublicKeyData();
      if (spki.getAlgorithm() == null
          || keyData == null
          || keyData.getPadBits() != 0
          || keyData.getOctets().length == 0) {
        throw new InvalidKeyException(
            "Could not parse PEM section into " + keyType + " public key");
      }
      return spki;
    } catch (IOException | RuntimeException e) {
      throw new InvalidKeyException(
          "Could not parse PEM section into " + keyType + " public key", e);
    }
  }

  private static PublicKey convertToPublicKey(SubjectPublicKeyInfo spki, String keyType)
      throws InvalidKeyException {
    try {
      return new JcaPEMKeyConverter()
          .setProvider(BouncyCastleProvider.PROVIDER_NAME)
          .getPublicKey(spki);
    } catch (PEMException e) {
      throw new InvalidKeyException("Could not convert " + keyType + " public key", e);
    }
  }

  // Legacy keytype compatibility for historical P-256 roots (only valid with ecdsa-sha2-nistp256);
  // context: https://github.com/awslabs/tough/issues/754
  private static boolean isEcdsaP256KeyType(String keyType) {
    return "ecdsa-sha2-nistp256".equals(keyType) || "ecdsa".equals(keyType);
  }
}
