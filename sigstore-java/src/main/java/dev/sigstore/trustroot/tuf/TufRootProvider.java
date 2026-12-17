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

import dev.sigstore.tuf.FileExceedsMaxLengthException;
import dev.sigstore.tuf.RootProvider;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Objects;

/** An interface for providing the initial TUF root metadata JSON to {@link SigstoreTufClient}. */
@FunctionalInterface
public interface TufRootProvider {
  String get() throws IOException;

  /** Returns a provider that supplies the given TUF root metadata JSON string. */
  static TufRootProvider fromString(String rootJson) {
    RootProvider provider = RootProvider.fromString(rootJson);
    return provider::get;
  }

  /** Returns a provider that reads TUF root metadata JSON from the given file path. */
  static TufRootProvider fromFile(Path path) {
    Objects.requireNonNull(path, "path must not be null");
    RootProvider provider = RootProvider.fromFile(path);
    return () -> {
      try {
        return provider.get();
      } catch (FileExceedsMaxLengthException ex) {
        throw new IOException(ex.getMessage(), ex);
      }
    };
  }
}
