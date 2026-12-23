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

import com.google.common.base.Preconditions;
import com.google.common.hash.HashCode;
import com.google.common.io.MoreFiles;
import dev.sigstore.encryption.Hashers;
import java.io.IOException;
import java.nio.file.AccessMode;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.annotation.Nullable;

final class PathOrDigest {
  @Nullable private final Path path;
  @Nullable private final HashCode digest;

  private PathOrDigest(@Nullable Path path, @Nullable HashCode digest) {
    this.path = path;
    this.digest = digest;
  }

  static PathOrDigest from(Path path) {
    return new PathOrDigest(Preconditions.checkNotNull(path), null);
  }

  static PathOrDigest from(byte[] digest) throws KeylessVerificationException {
    Preconditions.checkNotNull(digest);
    if (digest.length == 0) {
      throw new KeylessVerificationException("Provided artifact digest must not be empty");
    }
    return new PathOrDigest(null, HashCode.fromBytes(digest));
  }

  void checkReadable() throws KeylessVerificationException {
    if (path == null) {
      return;
    }
    try {
      path.getFileSystem().provider().checkAccess(path, AccessMode.READ);
    } catch (IOException | SecurityException | UnsupportedOperationException ex) {
      throw new KeylessVerificationException("Could not hash artifact: " + path, ex);
    }
    if (Files.isDirectory(path)) {
      throw new KeylessVerificationException(
          "Could not hash artifact: " + path + " is a directory");
    }
  }

  HashCode getDigest(AlgorithmRegistry.HashAlgorithm hashAlgorithm)
      throws KeylessVerificationException {
    if (digest != null) {
      return digest;
    }
    try {
      return MoreFiles.asByteSource(path).hash(Hashers.from(hashAlgorithm));
    } catch (IOException ex) {
      throw new KeylessVerificationException("Could not hash artifact: " + path, ex);
    }
  }
}
