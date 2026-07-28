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

import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Base64;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeysTest {

  @Test
  void parseMlDsa44() throws InvalidKeySpecException {
    var base64Key =
        "MIIFMjALBglghkgBZQMEAxEDggUhAH382vO7Yz0r2Ehlsk4V0uue5OIBa7BavuDVoa45t7PEIL8XJ61KmckGqqQkIXW0Lh89wGuJbW66QOmWVo9CKfprvFzZN+ip7adxmkbXYyUYrK3xv7f5thS+pdPIphkbZomg0dirP76lJOmlbSMuji+pR7uNIqYhw8sHc+VENPo/l7/7ZZymSfmykGkkVcfLhxgC5yZab6EOTr+jA7rWrwNRoHHbDwrRi813TCCQZbehLVwwAoF6+H1Baz4hCrvnxZPBFxQb6slwR4EDh0KliRITiWyEgjesVp5aH42R/JMWa1S3NglCy3HKYP39RxDdcAqWHDzFAAQ/nwCH2kl7XP7pojoSCZw8yi84p+vAiUzlDm7OH/2v53vxCbO0AaxOLG96Kf88Nopz9tly9avKqpFSZuGEp2b0jVBdQnWXItBJ2BGYKGsvB70AFk6hOSVjcUBgzsIgcRk3TWzhvtTcjwfPAK3Y398zxyGH6SfeshJqudri1RUx0uIaMhODn4Mx5dDoiC/qrInHUZlpGv4IULxNUrCOss7d8CyVW+J941r5k5Ce/+iml+gYDDbDIeQtnppzQfeP/vuDDy35yDW9dzaaFtoTlFqHfM81watLJ5ojNgq9+TmZ/byk87ejSHdV9xgk8BIckQmFsSi8IqJV6VeFD2VU6BPhwa5BsUL1PaPxZJYSqJAgzJfgwBOp4ewU/7H9hCYFa4huwfsO5XZ77Q+AAdojkwtbFa5PcntlI1EWiLS5/QRS01Ra+oDnRAk0atER+PUdypjeCnA8UPMxnfxgQzwVmdeu+UPRpl4fUxK3seJKaBgWJJ8bTCRo3Ac2zKzZ5SaKmiwTJAHy0DeMMO+rfE1v+p2mbwOQoklNrkMDJb5+wGjD9fqQHQZk8N0GEuU6KPDBXK1PrDRekd7efLqX+hgxeAIX5OKRmpDRY7ZtlBqh2q6l9yRzThS0l4qNg1I9CsVDalPn4yLT35SqTJ5ktW05cIPY44wXOQxQbkrI1WOFuOt7T8qRln8ZKy2nJOrQ6W/28WqQ4x7KpV11HkEsfgIibzeBonvpOHhhEh7L+OdkewiDnMFdrQfb91PI8dYjQPdkbMD4mmpxYAEXcLYrRqPhbmdb3GOs4pkYnTlZIAsc554EK5vTlj2dMROxyY8EeVfyLYR3TwU9FQZDVrBvFxR03acbNq0KNM0YzSnx32ISlnlShn2wSlNCVODVhuS+dOoAoMGPGEnM2zB7O9i2fJ7AvdSp7i/9eEMETTftkYqVZtDwRYV+n5I2gX8Sx8rK654UK1pvGPgdrZ+QGwsy3JbfvFeRCmwytdoRSPSUQdJcw4wJsQiBfPd+LZKAIt2HyVg/OX47n8O7cjc2QwiZWN5LzXHFlZomb/8CGXeOnkXdIlhJhkDViVX/Nb/v7r14rV3sYyIi2H+qvZYzPNsFADWw3h+pcnG8/8AVsMzU7EGw7oEzO+LGK/roSmXaFtMzwsDhTRV9K32fE6WM5iDAB78HI0lE+0sQ5cbRDSWtT0l7FrCpCYb3rIgYkyeJR2ZLgkF7WToIOXuWyxRsiEJ79whk097sXPa4992frKVoiF6kCO0gjSJQIUAO9Hf4w1ODc7p+OkbmTSwQLD8sOSGzdMpirvg8jN4lEV4+gFXSuod9KWXex6WKbyZxbXvBa9AvaCPqbQGDtuBFGnnb5vmSaCSq6CJ7W0N9ykf44wk6UqazhQ+VdNRKtHWDKvMv4TBf/8KMussh9cWhQcROYms=";
    Assertions.assertEquals(
        "ML-DSA-44", Keys.parseMlDsa44(Base64.decode(base64Key)).getAlgorithm());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVqBnvab9XEVlTLW4iGKBIdrL6Sxf0x5vclZyXtR6hl79/o+RSgyr1ZQKLLCUC20imDWUgFMmfLu4UUiKNcI2uQ==",
        "AQID"
      })
  void parseMlDsa44_bad(String base64Key) {
    Assertions.assertThrows(
        InvalidKeySpecException.class, () -> Keys.parseMlDsa44(Base64.decode(base64Key)));
  }

  @Test
  void parseMlDsa44_otherParameterSet() throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    var mldsa65Key = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair().getPublic();
    Assertions.assertThrows(
        InvalidKeySpecException.class, () -> Keys.parseMlDsa44(mldsa65Key.getEncoded()));
  }
}
