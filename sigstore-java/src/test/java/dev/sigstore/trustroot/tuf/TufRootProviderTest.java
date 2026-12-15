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
package dev.sigstore.trustroot.tuf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.sigstore.tuf.FileExceedsMaxLengthException;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TufRootProviderTest {

  @TempDir Path tempDir;

  @Test
  void fromString_returnsExactContent() throws Exception {
    String json = "{\"signed\":{\"_type\":\"root\"}}";
    assertEquals(json, TufRootProvider.fromString(json).get());
  }

  @Test
  void fromString_rejectsNull() {
    assertThrows(NullPointerException.class, () -> TufRootProvider.fromString(null));
  }

  @Test
  void fromFile_readsValidUtf8() throws Exception {
    Path rootFile = tempDir.resolve("root.json");
    String json = "{\"signed\":{\"_type\":\"root\",\"note\":\"utf8-\u00e9\"}}";
    Files.writeString(rootFile, json, StandardCharsets.UTF_8);

    assertEquals(json, TufRootProvider.fromFile(rootFile).get());
  }

  @Test
  void fromFile_rejectsNull() {
    assertThrows(NullPointerException.class, () -> TufRootProvider.fromFile(null));
  }

  @Test
  void fromFile_rejectsOversizedFile() throws Exception {
    Path rootFile = tempDir.resolve("oversized-root.json");
    // Exceeds sigstore-tuf's package-private MetaFetcher.MAX_META_BYTES (99 KiB).
    byte[] content = new byte[100 * 1024];
    Arrays.fill(content, (byte) 'a');
    Files.write(rootFile, content);

    TufRootProvider provider = TufRootProvider.fromFile(rootFile);
    IOException ex = assertThrows(IOException.class, provider::get);
    assertInstanceOf(FileExceedsMaxLengthException.class, ex.getCause());
  }

  @Test
  void fromFile_rejectsMalformedUtf8() throws Exception {
    Path rootFile = tempDir.resolve("bad-utf8.json");
    Files.write(rootFile, new byte[] {(byte) 0xFF, (byte) 0xFE, (byte) 0xFD});

    TufRootProvider provider = TufRootProvider.fromFile(rootFile);
    assertThrows(CharacterCodingException.class, provider::get);
  }

  @Test
  void fromFile_rejectsMissingFile() {
    TufRootProvider provider = TufRootProvider.fromFile(tempDir.resolve("missing-root.json"));
    assertThrows(NoSuchFileException.class, provider::get);
  }
}
