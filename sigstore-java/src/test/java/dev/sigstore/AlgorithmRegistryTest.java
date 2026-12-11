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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.sigstore.encryption.Keys;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X962Parameters;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ECPoint;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveSpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

public class AlgorithmRegistryTest {

  @Test
  public void testGetHashAlgorithm_Unsupported() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("DSA");
    keyPairGen.initialize(2048);
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertThrows(
        UnsupportedAlgorithmException.class,
        () -> AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_RSA_2048() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("RSA");
    keyPairGen.initialize(2048);
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_RSA_PKCS1V15_2048_SHA256,
        AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_RSA_3072() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("RSA");
    keyPairGen.initialize(3072);
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_RSA_PKCS1V15_3072_SHA256,
        AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_RSA_4096() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("RSA");
    keyPairGen.initialize(4096);
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_RSA_PKCS1V15_4096_SHA256,
        AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_EC_P256() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("EC");
    keyPairGen.initialize(new ECGenParameterSpec("secp256r1"));
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P256_SHA_256,
        AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_EC_P384() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("EC");
    keyPairGen.initialize(new ECGenParameterSpec("secp384r1"));
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P384_SHA_384,
        AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_EC_P521() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("EC");
    keyPairGen.initialize(new ECGenParameterSpec("secp521r1"));
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertEquals(
        AlgorithmRegistry.SigningAlgorithm.PKIX_ECDSA_P521_SHA_512,
        AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @ParameterizedTest
  @CsvSource({
    "secp256r1, PKIX_ECDSA_P256_SHA_256",
    "secp384r1, PKIX_ECDSA_P384_SHA_384",
    "secp521r1, PKIX_ECDSA_P521_SHA_512"
  })
  public void testGetSigningAlgorithm_EC_BouncyCastleParsed(
      String curveName, AlgorithmRegistry.SigningAlgorithm expected) throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("EC");
    keyPairGen.initialize(new ECGenParameterSpec(curveName));
    var bcPublicKey = Keys.parseEcdsa(keyPairGen.generateKeyPair().getPublic().getEncoded());
    assertEquals("ECDSA", bcPublicKey.getAlgorithm());
    assertInstanceOf(BCECPublicKey.class, bcPublicKey);
    assertEquals(expected, AlgorithmRegistry.getSigningAlgorithm(bcPublicKey));
  }

  @ParameterizedTest
  @CsvSource({
    "secp256r1, PKIX_ECDSA_P256_SHA_256",
    "secp384r1, PKIX_ECDSA_P384_SHA_384",
    "secp521r1, PKIX_ECDSA_P521_SHA_512"
  })
  public void testGetSigningAlgorithm_EC_ExplicitParamsMatchingNistAccepted(
      String curveName, AlgorithmRegistry.SigningAlgorithm expected) throws Exception {
    var x9 = SECNamedCurves.getByName(curveName);
    var spki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, new X962Parameters(x9)),
            x9.getG().multiply(BigInteger.valueOf(7)).getEncoded(false));
    var parsedKey = assertInstanceOf(BCECPublicKey.class, Keys.parseEcdsa(spki.getEncoded()));
    assertFalse(parsedKey.getParams() instanceof ECNamedCurveSpec);
    assertEquals(expected, AlgorithmRegistry.getSigningAlgorithm(parsedKey));
  }

  @ParameterizedTest
  @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
  public void testGetSigningAlgorithm_EC_ExplicitParamsForgedGeneratorRejected(String curveName)
      throws Exception {
    var x9 = SECNamedCurves.getByName(curveName);
    // CurveBall-style forgery: valid point G' = 2G on the same curve with the same order and
    // cofactor.
    var forgedX9 =
        new X9ECParameters(
            x9.getCurve(), new X9ECPoint(x9.getG().twice(), false), x9.getN(), x9.getH());
    var spki =
        new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(
                X9ObjectIdentifiers.id_ecPublicKey, new X962Parameters(forgedX9)),
            x9.getG().multiply(BigInteger.valueOf(7)).getEncoded(false));
    var forgedKey = assertInstanceOf(BCECPublicKey.class, Keys.parseEcdsa(spki.getEncoded()));
    var ex =
        assertThrows(
            UnsupportedAlgorithmException.class,
            () -> AlgorithmRegistry.getSigningAlgorithm(forgedKey));
    assertEquals("Unsupported EC curve parameters", ex.getMessage());
  }

  @Test
  public void testGetSigningAlgorithm_EC_ForgedCurveWithSameOrderRejected() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("EC");
    keyPairGen.initialize(new ECGenParameterSpec("secp384r1"));
    var realKey = (ECPublicKey) keyPairGen.generateKeyPair().getPublic();
    var realParams = realKey.getParams();

    // Same order, modified cofactor
    assertForgedParamsRejected(
        realKey,
        new ECParameterSpec(
            realParams.getCurve(),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor() + 1));

    // Same order, modified generator G
    var realG = realParams.getGenerator();
    assertForgedParamsRejected(
        realKey,
        new ECParameterSpec(
            realParams.getCurve(),
            new ECPoint(realG.getAffineX().add(BigInteger.ONE), realG.getAffineY()),
            realParams.getOrder(),
            realParams.getCofactor()));

    // Same order, modified curve parameter a
    var realCurve = realParams.getCurve();
    assertForgedParamsRejected(
        realKey,
        new ECParameterSpec(
            new EllipticCurve(
                realCurve.getField(), realCurve.getA().add(BigInteger.ONE), realCurve.getB()),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor()));

    // Same order, modified curve parameter b
    assertForgedParamsRejected(
        realKey,
        new ECParameterSpec(
            new EllipticCurve(
                realCurve.getField(), realCurve.getA(), realCurve.getB().add(BigInteger.ONE)),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor()));

    // Same order, modified field prime p
    var realField = (ECFieldFp) realCurve.getField();
    var forgedField = new ECFieldFp(realField.getP().nextProbablePrime());
    assertForgedParamsRejected(
        realKey,
        new ECParameterSpec(
            new EllipticCurve(forgedField, realCurve.getA(), realCurve.getB()),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor()));
  }

  @Test
  public void testGetSigningAlgorithm_EC_NullParamsOrOrderRejected() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("EC");
    keyPairGen.initialize(new ECGenParameterSpec("secp384r1"));
    var realKey = (ECPublicKey) keyPairGen.generateKeyPair().getPublic();

    var nullParamsKey = ecKeyWithParams(realKey.getW(), null);
    var ex1 =
        assertThrows(
            UnsupportedAlgorithmException.class,
            () -> AlgorithmRegistry.getSigningAlgorithm(nullParamsKey));
    assertEquals("EC key is missing curve parameters", ex1.getMessage());

    var realParams = realKey.getParams();
    var nullOrderParams =
        new ECParameterSpec(
            realParams.getCurve(),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor()) {
          @Override
          public BigInteger getOrder() {
            return null;
          }
        };
    var nullOrderKey = ecKeyWithParams(realKey.getW(), nullOrderParams);
    var ex2 =
        assertThrows(
            UnsupportedAlgorithmException.class,
            () -> AlgorithmRegistry.getSigningAlgorithm(nullOrderKey));
    assertEquals("EC key is missing curve order", ex2.getMessage());

    var nullCurveParams =
        new ECParameterSpec(
            realParams.getCurve(),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor()) {
          @Override
          public EllipticCurve getCurve() {
            return null;
          }
        };
    assertForgedParamsRejected(realKey, nullCurveParams);

    var nullGeneratorParams =
        new ECParameterSpec(
            realParams.getCurve(),
            realParams.getGenerator(),
            realParams.getOrder(),
            realParams.getCofactor()) {
          @Override
          public ECPoint getGenerator() {
            return null;
          }
        };
    assertForgedParamsRejected(realKey, nullGeneratorParams);
  }

  private static void assertForgedParamsRejected(
      ECPublicKey realKey, ECParameterSpec forgedParams) {
    var forgedKey = ecKeyWithParams(realKey.getW(), forgedParams);
    var ex =
        assertThrows(
            UnsupportedAlgorithmException.class,
            () -> AlgorithmRegistry.getSigningAlgorithm(forgedKey));
    assertEquals("Unsupported EC curve parameters", ex.getMessage());
  }

  private static ECPublicKey ecKeyWithParams(ECPoint w, ECParameterSpec params) {
    return new ECPublicKey() {
      @Override
      public ECPoint getW() {
        return w;
      }

      @Override
      public ECParameterSpec getParams() {
        return params;
      }

      @Override
      public String getAlgorithm() {
        return "EC";
      }

      @Override
      public String getFormat() {
        return null;
      }

      @Override
      public byte[] getEncoded() {
        return null;
      }
    };
  }

  @Test
  public void testGetHashAlgorithm_RSA_UnsupportedLength() throws Exception {
    var keyPairGen = KeyPairGenerator.getInstance("RSA");
    keyPairGen.initialize(1024);
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertThrows(
        UnsupportedAlgorithmException.class,
        () -> AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_RSA_NotRsaPublicKey() {
    PublicKey mockRsaKey =
        new PublicKey() {
          @Override
          public String getAlgorithm() {
            return "RSA";
          }

          @Override
          public String getFormat() {
            return null;
          }

          @Override
          public byte[] getEncoded() {
            return null;
          }
        };
    assertThrows(
        IllegalStateException.class, () -> AlgorithmRegistry.getSigningAlgorithm(mockRsaKey));
  }

  @Test
  public void testGetHashAlgorithm_EC_UnsupportedCurve() throws Exception {
    Security.addProvider(new BouncyCastleProvider());

    var keyPairGen = KeyPairGenerator.getInstance("EC", "BC");
    keyPairGen.initialize(new ECGenParameterSpec("secp256k1"));
    var publicKey = keyPairGen.generateKeyPair().getPublic();
    assertThrows(
        UnsupportedAlgorithmException.class,
        () -> AlgorithmRegistry.getSigningAlgorithm(publicKey));
  }

  @Test
  public void testGetHashAlgorithm_EC_NotEcPublicKey() {
    PublicKey mockEcKey =
        new PublicKey() {
          @Override
          public String getAlgorithm() {
            return "EC";
          }

          @Override
          public String getFormat() {
            return null;
          }

          @Override
          public byte[] getEncoded() {
            return null;
          }
        };
    assertThrows(
        IllegalStateException.class, () -> AlgorithmRegistry.getSigningAlgorithm(mockEcKey));
  }
}
