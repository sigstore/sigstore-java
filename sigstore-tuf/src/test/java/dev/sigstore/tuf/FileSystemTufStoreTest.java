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
package dev.sigstore.tuf;

import static org.junit.jupiter.api.Assertions.*;

import dev.sigstore.common.json.JsonParseException;
import dev.sigstore.tuf.model.Root;
import dev.sigstore.tuf.model.RootRole;
import dev.sigstore.tuf.model.Timestamp;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class FileSystemTufStoreTest {

  public static final String REPO = "synthetic/test-template";

  @Test
  void newFileSystemStore_empty(@TempDir Path repoBase) throws Exception {
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    assertFalse(tufStore.readMeta(RootRole.ROOT, Root.class).isPresent());
  }

  @Test
  void newFileSystemStore_hasRepo(@TempDir Path repoBase) throws Exception {
    TestResources.setupRepoFiles(REPO, repoBase, "root.json");
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    assertTrue(tufStore.readMeta(RootRole.ROOT, Root.class).isPresent());
  }

  @Test
  void writeMeta(@TempDir Path repoBase) throws Exception {
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    assertFalse(repoBase.resolve("root.json").toFile().exists());
    tufStore.writeMeta(
        RootRole.ROOT, TestResources.loadRoot(TestResources.UPDATER_SYNTHETIC_TRUSTED_ROOT));
    assertEquals(2, repoBase.toFile().list().length, "Expect 2: root.json plus the /targets dir.");
    assertTrue(repoBase.resolve("root.json").toFile().exists());
    assertTrue(repoBase.resolve("targets").toFile().isDirectory());
  }

  @Test
  void clearMeta(@TempDir Path repoBase) throws IOException {
    TestResources.setupRepoFiles(REPO, repoBase, "snapshot.json", "timestamp.json");
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    assertTrue(repoBase.resolve("snapshot.json").toFile().exists());
    assertTrue(repoBase.resolve("timestamp.json").toFile().exists());
    tufStore.clearMeta(RootRole.TIMESTAMP);
    assertTrue(repoBase.resolve("snapshot.json").toFile().exists());
    assertFalse(repoBase.resolve("timestamp.json").toFile().exists());
  }

  @Test
  void writeMeta_overwritesAndCleansUpTempFileOnFailure(@TempDir Path repoBase) throws Exception {
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    Root v1 = TestResources.loadRoot(TestResources.UPDATER_SYNTHETIC_TRUSTED_ROOT);
    Root v2 =
        TestResources.loadRoot(
            TestResources.TUF_TEST_DATA_DIRECTORY.resolve(REPO).resolve("2.root.json"));

    tufStore.writeMeta(RootRole.ROOT, v1);
    tufStore.writeMeta(RootRole.ROOT, v2);
    assertEquals(
        2, tufStore.readMeta(RootRole.ROOT, Root.class).orElseThrow().getSignedMeta().getVersion());
    assertNoTempFiles(repoBase);

    if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
      Path baseline = repoBase.resolve("baseline");
      Files.write(baseline, new byte[0]);
      assertEquals(
          Files.getPosixFilePermissions(baseline),
          Files.getPosixFilePermissions(repoBase.resolve("root.json")));
    }

    // A non-empty directory at the destination causes Files.move to fail; temp file must be
    // removed.
    Path blockedTarget = repoBase.resolve("blocked.json");
    Files.createDirectory(blockedTarget);
    Files.writeString(blockedTarget.resolve("child"), "x", StandardCharsets.UTF_8);
    assertThrows(IOException.class, () -> tufStore.writeMeta("blocked", v2));
    assertNoTempFiles(repoBase);
  }

  @Test
  void writeTarget_overwritesWithoutLeavingTempFiles(@TempDir Path repoBase) throws Exception {
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    byte[] first = "first".getBytes(StandardCharsets.UTF_8);
    byte[] second = "second".getBytes(StandardCharsets.UTF_8);

    tufStore.writeTarget("subdir/test.txt", first);
    assertArrayEquals(first, tufStore.readTarget("subdir/test.txt"));
    tufStore.writeTarget("subdir/test.txt", second);
    assertArrayEquals(second, tufStore.readTarget("subdir/test.txt"));
    assertNoTempFiles(tufStore.getTargetsDir());
  }

  private static void assertNoTempFiles(Path dir) throws IOException {
    try (var entries = Files.list(dir)) {
      List<Path> tempFiles =
          entries.filter(p -> p.getFileName().toString().startsWith(".tuf-")).toList();
      assertTrue(tempFiles.isEmpty(), "Unexpected leftover temp files: " + tempFiles);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "null", "{\"signed\":{\"_type\":\"tim"})
  void readMeta_corruptOrEmpty_throwsJsonParseException(String content, @TempDir Path repoBase)
      throws Exception {
    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    Files.writeString(repoBase.resolve("timestamp.json"), content, StandardCharsets.UTF_8);
    assertThrows(
        JsonParseException.class, () -> tufStore.readMeta(RootRole.TIMESTAMP, Timestamp.class));
  }

  @Test
  void readMeta_malformedUtf8_throwsJsonParseException(@TempDir Path repoBase) throws Exception {
    TestResources.setupRepoFiles(REPO, repoBase, "timestamp.json");
    Path timestampFile = repoBase.resolve("timestamp.json");
    byte[] bytes = Files.readAllBytes(timestampFile);
    // Corrupt a byte inside the JSON string content so only strict UTF-8 decoding rejects it.
    int keyidIndex = new String(bytes, StandardCharsets.UTF_8).indexOf("\"keyid\":\"");
    assertTrue(keyidIndex >= 0);
    bytes[keyidIndex + 9] = (byte) 0xFF;
    Files.write(timestampFile, bytes);

    FileSystemTufStore tufStore = FileSystemTufStore.newFileSystemStore(repoBase);
    JsonParseException ex =
        assertThrows(
            JsonParseException.class, () -> tufStore.readMeta(RootRole.TIMESTAMP, Timestamp.class));
    assertInstanceOf(CharacterCodingException.class, ex.getCause());
  }
}
