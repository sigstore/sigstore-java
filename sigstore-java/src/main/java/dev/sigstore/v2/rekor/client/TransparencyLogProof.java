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
package dev.sigstore.v2.rekor.client;

import dev.sigstore.rekor.client.RekorParseException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.immutables.value.Value;

/** Represents a Transparency Log Proof as defined by the c2sp.org/tlog-proof@v1 specification. */
@Value.Immutable
public interface TransparencyLogProof {

  String TLOG_PROOF_VERSION = "c2sp.org/tlog-proof@v1";

  /** The log index. */
  long getLogIndex();

  /** The Merkle inclusion proof hashes. */
  List<byte[]> getHashes();

  /** The raw checkpoint string. */
  String getCheckpoint();

  /** The list of raw extra payloads. */
  List<byte[]> getExtra();

  /**
   * Parses the claim lines of the extra line into a map from claim name to value. Each claim line
   * is {@code name:value}.
   *
   * @throws RekorParseException if the extra line or a claim line is malformed
   */
  default Map<String, String> parseExtraData() throws RekorParseException {
    if (getExtra().isEmpty()) {
      return Collections.emptyMap();
    }
    if (getExtra().size() > 1) {
      throw new RekorParseException("transparency log proof has more than one extra line");
    }
    String[] claimLines = new String(getExtra().get(0), StandardCharsets.UTF_8).split("\n");
    Map<String, String> claims = new HashMap<>();
    for (int i = 0; i < claimLines.length; i++) {
      int colon = claimLines[i].indexOf(':');
      if (colon <= 0) {
        throw new RekorParseException("claim line " + (i + 1) + " is not in the form name:value");
      }
      String name = claimLines[i].substring(0, colon);
      if (claims.putIfAbsent(name, claimLines[i].substring(colon + 1)) != null) {
        throw new RekorParseException("claim name \"" + name + "\" appears more than once");
      }
    }
    return Collections.unmodifiableMap(claims);
  }

  /** Reconstructs the exact c2sp.org/tlog-proof@v1 textual format. */
  default String toProofString() {
    StringBuilder sb = new StringBuilder();
    sb.append(TLOG_PROOF_VERSION).append("\n");
    for (byte[] e : getExtra()) {
      sb.append("extra ").append(Base64.getEncoder().encodeToString(e)).append("\n");
    }
    sb.append("index ").append(getLogIndex()).append("\n");
    for (byte[] hash : getHashes()) {
      sb.append(Base64.getEncoder().encodeToString(hash)).append("\n");
    }
    sb.append("\n");
    sb.append(getCheckpoint());
    return sb.toString();
  }

  /** Parses a raw byte array containing a c2sp.org/tlog-proof@v1 formatted proof. */
  static TransparencyLogProof parse(byte[] proofBytes) {
    String proofStr = new String(proofBytes, StandardCharsets.UTF_8);
    // Empty line separates hashes from checkpoint
    int separator = proofStr.indexOf("\n\n");
    if (separator == -1) {
      throw new IllegalArgumentException(
          "TransparencyLogProof missing empty line before checkpoint");
    }
    String[] lines = proofStr.substring(0, separator).split("\n", -1);

    if (!lines[0].equals(TLOG_PROOF_VERSION)) {
      throw new IllegalArgumentException("Invalid TransparencyLogProof version or format");
    }

    ImmutableTransparencyLogProof.Builder builder = ImmutableTransparencyLogProof.builder();

    int i = 1;
    // Parse extra and index
    if (i < lines.length && lines[i].startsWith("extra ")) {
      builder.addExtra(decodeBase64(lines[i].substring(6)));
      i++;
    }
    if (i == lines.length || !lines[i].startsWith("index ")) {
      throw new IllegalArgumentException("TransparencyLogProof missing 'index' line");
    }
    String index = lines[i].substring(6);
    if (!index.matches("0|[1-9][0-9]*")) {
      throw new IllegalArgumentException("Invalid TransparencyLogProof index");
    }
    builder.logIndex(Long.parseLong(index));
    i++;

    // Parse hashes until empty line
    for (; i < lines.length; i++) {
      byte[] hash = decodeBase64(lines[i]);
      if (hash.length != 32) {
        throw new IllegalArgumentException("TransparencyLogProof hash is not 32 bytes long");
      }
      builder.addHashes(hash);
    }

    // Parse checkpoint (the rest of the lines)
    String checkpoint = proofStr.substring(separator + 2);
    if (checkpoint.isEmpty()) {
      throw new IllegalArgumentException("TransparencyLogProof missing checkpoint");
    }
    builder.checkpoint(checkpoint);

    return builder.build();
  }

  private static byte[] decodeBase64(String encoded) {
    byte[] decoded = Base64.getDecoder().decode(encoded);
    if (decoded.length == 0 || !Base64.getEncoder().encodeToString(decoded).equals(encoded)) {
      throw new IllegalArgumentException("TransparencyLogProof base64 is not canonical");
    }
    return decoded;
  }
}
