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

import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.InvalidKeySpecException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.BERSequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.util.encoders.Base64;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeysTest {

  @Test
  void parseRsa() throws InvalidKeySpecException {
    var base64Key =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAghWkDAnX9F5QZZ9NxIWg9vcjULtD/kkbQwlcSm22e06FrgOdiFy1fKN/Ng32qEk1ZIKyi0HFzZxzPIcvg7eaFTRb7+AQiG6eMDmUzPGr67Jp0Di2ncH9+uOZmv4PVKovvQLq7qnEwbDk0HttxUscLQ2e36Lfv/2lpGW7apVmHVMoC5kwZ3KTiAk/DUtDhD4VQjU2rBy6OneO6pm6vdNzG4Jktjc0uUKFCRRUzydGEh05PgC9vSQu/EOiU+7aQPV1ZDUGpjg9tOM0SgaTOU3YSUfGiXZNHoiS2HwLyQPaxiHR2NPVH75bwnUFBHhdMxT1rhU+yLhXaweDQW6GQ0ti8wIDAQAB";
    Assertions.assertEquals("RSA", Keys.parseRsa(Base64.decode(base64Key)).getAlgorithm());
  }

  @Test
  void parseRsa_bad() {
    var base64Key =
        "MIIBIjANBgkqhkiG8w0BAQEFAAOCAQ8AMIIBCgKCAQEAghWkDAnX9F5QZZ9NxIWg9vcjULtD/kkbQwlcSm22e06FrgOdiFy1fKN/Ng32qEk1ZIKyi0HFzZxzPIcvg7eaFTRb7+AQiG6eMDmUzPGr67Jp0Di2ncH9+uOZmv4PVKovvQLq7qnEwbDk0HttxUscLQ2e36Lfv/2lpGW7apVmHVMoC5kwZ3KTiAk/DUtDhD4VQjU2rBy6OneO6pm6vdNzG4Jktjc0uUKFCRRUzydGEh05PgC9vSQu/EOiU+7aQPV1ZDUGpjg9tOM0SgaTOU3YSUfGiXZNHoiS2HwLyQPaxiHR2NPVH75bwnUFBHhdMxT1rhU+yLhXaweDQW6GQ0ti8wIDAQAB";
    Assertions.assertThrows(
        InvalidKeySpecException.class, () -> Keys.parseRsa(Base64.decode(base64Key)));
  }

  @Test
  void parseRsaPkcs1() throws InvalidKeySpecException {
    var base64Key =
        "MIICCgKCAgEA27A2MPQXm0I0v7/Ly5BIauDjRZF5Jor9vU+QheoE2UIIsZHcyYq3slHzSSHy2lLj1ZD2d91CtJ492ZXqnBmsr4TwZ9jQ05tW2mGIRI8u2DqN8LpuNYZGz/f9SZrjhQQmUttqWmtu3UoLfKz6NbNXUnoo+NhZFcFRLXJ8VporVhuiAmL7zqT53cXR3yQfFPCUDeGnRksnlhVIAJc3AHZZSHQJ8DEXMhh35TVv2nYhTI3rID7GwjXXw4ocz7RGDD37ky6p39Tl5NB71gT1eSqhZhGHEYHIPXraEBd5+3w9qIuLWlp5Ej/K6Mu4ELioXKCUimCbwy+Cs8UhHFlqcyg4AysOHJwIadXIa8LsY51jnVSGrGOEBZevopmQPNPtyfFY3dmXSS+6Z3RD2Gd6oDnNGJzpSyEk410Ag5uvNDfYzJLCWX9tU8lIxNwdFYmIwpd89HijyRyoGnoJ3entd63cvKfuuix5r+GHyKp1Xm1L5j5AWM6P+z0xigwkiXnt+adexAl1J9wdDxv/pUFEESRF4DG8DFGVtbdH6aR1A5/vD4krO4tC1QYUSeyL5Mvsw8WRqIFHcXtgybtxylljvNcGMV1KXQC8UFDmpGZVDSHx6v3e/BHMrZ7gjoCCfVMZ/cFcQi0W2AIHPYEMH/C95J2r4XbHMRdYXpovpOoT5Ca78gsCAwEAAQ==";
    Assertions.assertEquals("RSA", Keys.parseRsaPkcs1(Base64.decode(base64Key)).getAlgorithm());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "MIIBIjANBgkqikiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAghWkDAnX9F5QZZ9NxIWg9vcjULtD/kkbQwlcSm22e06FrgOdiFy1fKN/Ng32qEk1ZIKyi0HFzZxzPIcvg7eaFTRb7+AQiG6eMDmUzPGr67Jp0Di2ncH9+uOZmv4PVKovvQLq7qnEwbDk0HttxUscLQ2e36Lfv/2lpGW7apVmHVMoC5kwZ3KTiAk/DUtDhD4VQjU2rBy6OneO6pm6vdNzG4Jktjc0uUKFCRRUzydGEh05PgC9vSQu/EOiU+7aQPV1ZDUGpjg9tOM0SgaTOU3YSUfGiXZNHoiS2HwLyQPaxiHR2NPVH75bwnUFBHhdMxT1rhU+yLhXaweDQW6GQ0ti8wIDAQAB",
        "oIAjBgOE44AjIwEB",
        "MAA="
      })
  void parseRsaPkcs1_bad(String base64Key) {
    Assertions.assertThrows(
        InvalidKeySpecException.class, () -> Keys.parseRsaPkcs1(Base64.decode(base64Key)));
  }

  @Test
  void parseEd25519() throws InvalidKeySpecException {
    var base64Key = "MCowBQYDK2VwAyEAixzZOnx34hveTZ69J5iBCkmerK5Oh7EzJqTh3YY55jI=";
    Assertions.assertEquals("Ed25519", Keys.parseEd25519(Base64.decode(base64Key)).getAlgorithm());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "MCowBQYDK2VxAyEAixzZOnx34hveTZ69J5iBCkmerK5Oh7EzJqTh3YY55jI=",
        "AAAAAAAAAABwBQA="
      })
  void parseEd25519_bad(String base64Key) {
    Assertions.assertThrows(
        InvalidKeySpecException.class, () -> Keys.parseEd25519(Base64.decode(base64Key)));
  }

  @Test
  void parseEcdsa() throws InvalidKeySpecException {
    var base64Key =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVqBnvab9XEVlTLW4iGKBIdrL6Sxf0x5vclZyXtR6hl79/o+RSgyr1ZQKLLCUC20imDWUgFMmfLu4UUiKNcI2uQ==";
    Assertions.assertNotNull(Keys.parseEcdsa(Base64.decode(base64Key)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
  void parseEcdsa_curves(String curveName) throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec(curveName));
    var original = (ECPublicKey) kpg.generateKeyPair().getPublic();
    var parsed = Keys.parseEcdsa(original.getEncoded());
    Assertions.assertEquals("ECDSA", parsed.getAlgorithm());
    Assertions.assertInstanceOf(ECPublicKey.class, parsed);
    Assertions.assertEquals(
        original.getParams().getOrder(), ((ECPublicKey) parsed).getParams().getOrder());
  }

  @Test
  void parseEcdsa_namedCurves() throws Exception {
    byte[] p256 = generateEcKeyEncoded("secp256r1");
    byte[] p384 = generateEcKeyEncoded("secp384r1");
    byte[] p521 = generateEcKeyEncoded("secp521r1");

    Assertions.assertEquals("ECDSA", Keys.parseEcdsaP256(p256).getAlgorithm());
    Assertions.assertEquals("ECDSA", Keys.parseEcdsaP384(p384).getAlgorithm());
    Assertions.assertEquals("ECDSA", Keys.parseEcdsaP521(p521).getAlgorithm());

    Assertions.assertThrows(InvalidKeySpecException.class, () -> Keys.parseEcdsaP256(p384));
    Assertions.assertThrows(InvalidKeySpecException.class, () -> Keys.parseEcdsaP384(p256));
    Assertions.assertThrows(InvalidKeySpecException.class, () -> Keys.parseEcdsaP521(p384));
    Assertions.assertThrows(InvalidKeySpecException.class, () -> Keys.parseEcdsaP384(null));
    Assertions.assertThrows(InvalidKeySpecException.class, () -> Keys.parseEcdsaP384(new byte[0]));
  }

  @Test
  void parseEcdsaP384_nonDerBerRejected() throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(generateEcKeyEncoded("secp384r1"));
    ASN1EncodableVector v = new ASN1EncodableVector();
    v.add(spki.getAlgorithm());
    v.add(spki.getPublicKeyData());
    byte[] berBytes = new BERSequence(v).getEncoded();

    var ex =
        Assertions.assertThrows(InvalidKeySpecException.class, () -> Keys.parseEcdsaP384(berBytes));
    Assertions.assertEquals("ECDSA SubjectPublicKeyInfo must be DER encoded", ex.getMessage());
  }

  @Test
  void parseEcdsaP384_hybridPointRejected() throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(generateEcKeyEncoded("secp384r1"));
    byte[] pointOctets = spki.getPublicKeyData().getOctets().clone();
    Assertions.assertEquals(0x04, pointOctets[0]);
    // Convert uncompressed (0x04 || X || Y) to RFC 5480-forbidden hybrid form (0x06/0x07 || X || Y)
    pointOctets[0] = (byte) (0x06 | (pointOctets[pointOctets.length - 1] & 1));
    SubjectPublicKeyInfo hybridSpki =
        new SubjectPublicKeyInfo(spki.getAlgorithm(), new DERBitString(pointOctets));
    byte[] hybridBytes = hybridSpki.getEncoded();

    var ex =
        Assertions.assertThrows(
            InvalidKeySpecException.class, () -> Keys.parseEcdsaP384(hybridBytes));
    Assertions.assertEquals("Unsupported ECDSA public key point encoding", ex.getMessage());
  }

  @Test
  void parseEcdsaP384_compressedPointsAccepted() throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(generateEcKeyEncoded("secp384r1"));
    var x9 = SECNamedCurves.getByName("secp384r1");
    var point = x9.getCurve().decodePoint(spki.getPublicKeyData().getOctets()).normalize();
    // Negating a point on a prime curve flips Y's parity, deterministically yielding both 0x02 and
    // 0x03 compressed encodings.
    var seenPrefixes = new HashSet<Byte>();
    for (var p : List.of(point, point.negate().normalize())) {
      byte[] compressed = p.getEncoded(true);
      seenPrefixes.add(compressed[0]);
      byte[] compressedSpki =
          new SubjectPublicKeyInfo(spki.getAlgorithm(), new DERBitString(compressed)).getEncoded();
      var parsed =
          Assertions.assertInstanceOf(ECPublicKey.class, Keys.parseEcdsaP384(compressedSpki));
      Assertions.assertEquals(
          new ECPoint(p.getAffineXCoord().toBigInteger(), p.getAffineYCoord().toBigInteger()),
          parsed.getW());
    }
    Assertions.assertEquals(Set.of((byte) 0x02, (byte) 0x03), seenPrefixes);
  }

  private static byte[] generateEcKeyEncoded(String curveName) throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec(curveName));
    return kpg.generateKeyPair().getPublic().getEncoded();
  }

  @Test
  void parseEcdsa_bad() {
    var base64Key =
        "MFkwEwYHKoZIzj0CAQYIKoZJzj0DAQcDQgAEVqBnvab9XEVlTLW4iGKBIdrL6Sxf0x5vclZyXtR6hl79/o+RSgyr1ZQKLLCUC20imDWUgFMmfLu4UUiKNcI2uQ==";
    Assertions.assertThrows(
        InvalidKeySpecException.class, () -> Keys.parseEcdsa(Base64.decode(base64Key)));
  }
}
