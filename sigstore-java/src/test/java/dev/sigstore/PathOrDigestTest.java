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
package dev.sigstore;

import com.google.common.hash.HashCode;
import dev.sigstore.AlgorithmRegistry.HashAlgorithm;
import dev.sigstore.encryption.Hashers;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

public class PathOrDigestTest {

  @Test
  public void testFromPath_hashesAlgorithms(@TempDir Path tempDir) throws Exception {
    byte[] content = "hello sigstore\n".getBytes(StandardCharsets.UTF_8);
    Path file = tempDir.resolve("artifact.txt");
    Files.write(file, content);

    var artifact = PathOrDigest.from(file);
    artifact.checkReadable();
    for (var algorithm : HashAlgorithm.values()) {
      Assertions.assertEquals(
          Hashers.from(algorithm).hashBytes(content), artifact.getDigest(algorithm));
    }
  }

  @Test
  public void testFromDigest_defensiveCopyAndNoOpCheckReadable() throws Exception {
    byte[] raw = Hashers.from(HashAlgorithm.SHA2_256).hashBytes(new byte[] {1, 2, 3}).asBytes();
    HashCode expected = HashCode.fromBytes(raw);

    var artifact = PathOrDigest.from(raw);
    raw[0] ^= (byte) 0xff; // mutate caller's array after construction

    artifact.checkReadable();
    Assertions.assertEquals(expected, artifact.getDigest(HashAlgorithm.SHA2_256));
  }

  @Test
  public void testFrom_nullAndEmptyRejected() {
    Assertions.assertThrows(NullPointerException.class, () -> PathOrDigest.from((Path) null));
    Assertions.assertThrows(NullPointerException.class, () -> PathOrDigest.from((byte[]) null));

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class, () -> PathOrDigest.from(new byte[0]));
    Assertions.assertEquals("Provided artifact digest must not be empty", ex.getMessage());
  }

  @Test
  public void testCheckReadable_missingAndDirectory(@TempDir Path tempDir) {
    Path missing = tempDir.resolve("does-not-exist.txt");
    var missingEx =
        Assertions.assertThrows(
            KeylessVerificationException.class, () -> PathOrDigest.from(missing).checkReadable());
    Assertions.assertEquals("Could not hash artifact: " + missing, missingEx.getMessage());
    Assertions.assertInstanceOf(NoSuchFileException.class, missingEx.getCause());

    var dirEx =
        Assertions.assertThrows(
            KeylessVerificationException.class, () -> PathOrDigest.from(tempDir).checkReadable());
    Assertions.assertEquals(
        "Could not hash artifact: " + tempDir + " is a directory", dirEx.getMessage());
    Assertions.assertNull(dirEx.getCause());
  }

  @Test
  public void testCheckReadable_unreadableFile(@TempDir Path tempDir) throws Exception {
    Path unreadable = tempDir.resolve("unreadable.txt");
    Files.writeString(unreadable, "secret");
    try {
      Files.setPosixFilePermissions(unreadable, Set.of());
    } catch (UnsupportedOperationException | IOException ex) {
      Assumptions.abort("POSIX file permissions not supported: " + ex.getMessage());
    }
    try {
      Assumptions.assumeFalse(
          Files.isReadable(unreadable), "Current user can still read chmod 000 files (e.g. root)");
      var ex =
          Assertions.assertThrows(
              KeylessVerificationException.class,
              () -> PathOrDigest.from(unreadable).checkReadable());
      Assertions.assertEquals("Could not hash artifact: " + unreadable, ex.getMessage());
      Assertions.assertInstanceOf(AccessDeniedException.class, ex.getCause());
    } finally {
      Files.setPosixFilePermissions(unreadable, PosixFilePermissions.fromString("rw-------"));
    }
  }

  @Test
  public void testCheckReadable_brokenSymlink(@TempDir Path tempDir) {
    Path missing = tempDir.resolve("does-not-exist.txt");
    Path brokenLink = tempDir.resolve("broken-link.txt");
    try {
      Files.createSymbolicLink(brokenLink, missing);
    } catch (UnsupportedOperationException | IOException ex) {
      Assumptions.abort("Symbolic links not supported: " + ex.getMessage());
    }

    var ex =
        Assertions.assertThrows(
            KeylessVerificationException.class,
            () -> PathOrDigest.from(brokenLink).checkReadable());
    Assertions.assertEquals("Could not hash artifact: " + brokenLink, ex.getMessage());
    Assertions.assertInstanceOf(NoSuchFileException.class, ex.getCause());
  }

  @Test
  public void testFromPath_zipFs(@TempDir Path tempDir) throws Exception {
    byte[] content = "zipfs artifact\n".getBytes(StandardCharsets.UTF_8);
    Path zipPath = tempDir.resolve("artifact.zip");
    try (var zos = new ZipOutputStream(Files.newOutputStream(zipPath))) {
      zos.putNextEntry(new ZipEntry("artifact.txt"));
      zos.write(content);
      zos.closeEntry();
    }
    try (var zipFs = FileSystems.newFileSystem(zipPath, (ClassLoader) null)) {
      var artifact = PathOrDigest.from(zipFs.getPath("/artifact.txt"));
      artifact.checkReadable();
      Assertions.assertEquals(
          Hashers.from(HashAlgorithm.SHA2_256).hashBytes(content),
          artifact.getDigest(HashAlgorithm.SHA2_256));
    }
  }

  @Test
  public void testIsPathAndModeGuards(@TempDir Path tempDir) throws Exception {
    Path file = tempDir.resolve("artifact.txt");
    Files.writeString(file, "hello");
    var pathArtifact = PathOrDigest.from(file);
    Assertions.assertTrue(pathArtifact.isPath());
    Assertions.assertThrows(IllegalStateException.class, pathArtifact::getDigest);

    byte[] raw = Hashers.from(HashAlgorithm.SHA2_256).hashBytes(new byte[] {1, 2, 3}).asBytes();
    var digestArtifact = PathOrDigest.from(raw);
    Assertions.assertFalse(digestArtifact.isPath());
    Assertions.assertEquals(HashCode.fromBytes(raw), digestArtifact.getDigest());
    Assertions.assertThrows(
        IllegalStateException.class,
        () -> digestArtifact.getDigests(Set.of(HashAlgorithm.SHA2_256)));
  }

  @Test
  public void testGetDigests_multiAlgorithm(@TempDir Path tempDir) throws Exception {
    byte[] content = "multi-algorithm hashing\n".getBytes(StandardCharsets.UTF_8);
    Path file = tempDir.resolve("artifact.txt");
    Files.write(file, content);

    var digests =
        PathOrDigest.from(file)
            .getDigests(
                Set.of(HashAlgorithm.SHA2_256, HashAlgorithm.SHA2_384, HashAlgorithm.SHA2_512));
    Assertions.assertEquals(
        Map.of(
            HashAlgorithm.SHA2_256, Hashers.from(HashAlgorithm.SHA2_256).hashBytes(content),
            HashAlgorithm.SHA2_384, Hashers.from(HashAlgorithm.SHA2_384).hashBytes(content),
            HashAlgorithm.SHA2_512, Hashers.from(HashAlgorithm.SHA2_512).hashBytes(content)),
        digests);
  }

  @Test
  @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  public void testGetDigests_emptySetDoesNotReadFile(@TempDir Path tempDir) throws Exception {
    Path fifo = createFifo(tempDir.resolve("unread.fifo"));
    Assertions.assertEquals(Map.of(), PathOrDigest.from(fifo).getDigests(Set.of()));
  }

  @Test
  @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  public void testGetDigests_singlePassFifo(@TempDir Path tempDir) throws Exception {
    Path fifo = createFifo(tempDir.resolve("artifact.fifo"));
    byte[] content = "single-pass fifo multi-algorithm\n".getBytes(StandardCharsets.UTF_8);

    var executor =
        Executors.newSingleThreadExecutor(
            r -> {
              Thread t = new Thread(r, "fifo-writer");
              t.setDaemon(true);
              return t;
            });
    var writerStarting = new CountDownLatch(1);
    var writer =
        executor.submit(
            () -> {
              writerStarting.countDown();
              Files.write(fifo, content);
              return null;
            });
    try {
      Assertions.assertTrue(writerStarting.await(5, TimeUnit.SECONDS));
      var digests =
          PathOrDigest.from(fifo)
              .getDigests(
                  Set.of(HashAlgorithm.SHA2_256, HashAlgorithm.SHA2_384, HashAlgorithm.SHA2_512));
      writer.get(5, TimeUnit.SECONDS);
      Assertions.assertEquals(
          Map.of(
              HashAlgorithm.SHA2_256, Hashers.from(HashAlgorithm.SHA2_256).hashBytes(content),
              HashAlgorithm.SHA2_384, Hashers.from(HashAlgorithm.SHA2_384).hashBytes(content),
              HashAlgorithm.SHA2_512, Hashers.from(HashAlgorithm.SHA2_512).hashBytes(content)),
          digests);
    } finally {
      if (!writer.isDone()) {
        try (var ignored = Files.newInputStream(fifo)) {
          // Unblock writer if hashing failed before opening the FIFO.
        } catch (IOException ignored) {
          // best-effort cleanup
        }
      }
      writer.cancel(true);
      executor.shutdownNow();
    }
  }

  private static Path createFifo(Path fifo) throws InterruptedException {
    try {
      int rc = new ProcessBuilder("mkfifo", fifo.toString()).start().waitFor();
      Assumptions.assumeTrue(rc == 0, "mkfifo failed with exit code " + rc);
    } catch (IOException ex) {
      Assumptions.abort("mkfifo not available: " + ex.getMessage());
    }
    return fifo;
  }
}
