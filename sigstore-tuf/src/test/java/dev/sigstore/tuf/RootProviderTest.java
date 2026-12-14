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
package dev.sigstore.tuf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RootProviderTest {

  @TempDir Path tempDir;

  @Test
  void fromString_returnsExactContent() throws Exception {
    String json = "{\"signed\":{\"_type\":\"root\"}}";
    assertEquals(json, RootProvider.fromString(json).get());
  }

  @Test
  void fromString_rejectsNull() {
    assertThrows(NullPointerException.class, () -> RootProvider.fromString(null));
  }

  @Test
  void fromFile_allowsExactMaxSize() throws Exception {
    Path rootFile = tempDir.resolve("max-root.json");
    byte[] content = new byte[MetaFetcher.MAX_META_BYTES];
    Arrays.fill(content, (byte) 'a');
    Files.write(rootFile, content);

    String loaded = RootProvider.fromFile(rootFile).get();
    assertEquals(MetaFetcher.MAX_META_BYTES, loaded.length());
  }

  @Test
  void fromFile_rejectsOversizedFile() throws Exception {
    Path rootFile = tempDir.resolve("oversized-root.json");
    byte[] content = new byte[MetaFetcher.MAX_META_BYTES + 1];
    Arrays.fill(content, (byte) 'a');
    Files.write(rootFile, content);

    RootProvider provider = RootProvider.fromFile(rootFile);
    assertThrows(FileExceedsMaxLengthException.class, provider::get);
  }

  @Test
  void fromFile_rejectsMissingFile() {
    RootProvider provider = RootProvider.fromFile(tempDir.resolve("missing-root.json"));
    assertThrows(NoSuchFileException.class, provider::get);
  }
}
