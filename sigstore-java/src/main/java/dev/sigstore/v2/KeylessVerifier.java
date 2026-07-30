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
package dev.sigstore.v2;

import com.google.api.client.util.Preconditions;
import com.google.common.io.Files;
import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.errorprone.annotations.CheckReturnValue;
import dev.sigstore.AlgorithmRegistry.HashAlgorithm;
import dev.sigstore.KeylessVerificationException;
import dev.sigstore.TrustedRootProvider;
import dev.sigstore.encryption.Hashers;
import dev.sigstore.rekor.client.RekorParseException;
import dev.sigstore.rekor.client.RekorVerificationException;
import dev.sigstore.trustroot.SigstoreConfigurationException;
import dev.sigstore.v2.bundle.Bundle;
import dev.sigstore.v2.rekor.client.RekorVerifier;
import dev.sigstore.v2.rekor.client.VerifierKey;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

/** Verify TransparencyLogProofs from rekor signed using the keyless signing flow. */
public class KeylessVerifier {

  private final RekorVerifier rekorVerifier;

  private KeylessVerifier(RekorVerifier rekorVerifier) {
    this.rekorVerifier = rekorVerifier;
  }

  @CheckReturnValue
  public static KeylessVerifier.Builder builder() {
    return new KeylessVerifier.Builder();
  }

  public static class Builder {

    private TrustedRootProvider trustedRootProvider;

    @CanIgnoreReturnValue
    public Builder trustedRootProvider(TrustedRootProvider trustedRootProvider) {
      this.trustedRootProvider = trustedRootProvider;
      return this;
    }

    @CheckReturnValue
    public KeylessVerifier build() throws SigstoreConfigurationException {
      Preconditions.checkNotNull(trustedRootProvider, "trustedRootProvider must be set");
      var rekorVerifier =
          RekorVerifier.newRekorVerifier(VerifierKey.fromTrustedRoot(trustedRootProvider.get()));
      return new KeylessVerifier(rekorVerifier);
    }

    @CanIgnoreReturnValue
    public Builder sigstoreStagingDefaults() {
      trustedRootProvider = TrustedRootProvider.from(StagingTuf.clientBuilder());
      return this;
    }
  }

  /** Convenience wrapper around {@link #verify(byte[], Bundle, VerificationOptions)}. */
  public void verify(Path artifact, Bundle bundle, VerificationOptions options)
      throws KeylessVerificationException {
    try {
      var artifactDigest =
          Files.asByteSource(artifact.toFile())
              .hash(Hashers.from(HashAlgorithm.SHA2_256))
              .asBytes();
      verify(artifactDigest, bundle, options);
    } catch (IOException ex) {
      throw new KeylessVerificationException("Could not hash artifact: " + artifact, ex);
    }
  }

  /**
   * Verify that the inputs can attest to the validity of a signature using sigstore's keyless
   * infrastructure. If no exception is thrown, it should be assumed verification has passed.
   *
   * @param artifactDigest the digest of the artifact that is being verified
   * @param bundle the sigstore signature bundle to verify
   * @param options the keyless verification data and options
   * @throws KeylessVerificationException if the signing information could not be verified
   */
  public void verify(byte[] artifactDigest, Bundle bundle, VerificationOptions options)
      throws KeylessVerificationException {
    var policy = options.getIdentityPolicy();
    var proof = bundle.getTransparencyLogProof();
    Map<String, String> claims;
    try {
      claims = proof.parseExtraData();
    } catch (RekorParseException ex) {
      throw new KeylessVerificationException(
          "Could not parse the extra data in the transparency log proof: " + ex.getMessage(), ex);
    }
    policy.checkClaims(claims);
    byte[] leafHash = IdentityLeaf.oidcLeafHash(artifactDigest, policy.getIssuer(), claims);
    try {
      rekorVerifier.verifyProof(proof, leafHash);
    } catch (RekorVerificationException ex) {
      throw new KeylessVerificationException(
          "Transparency log inclusion proof could not be verified", ex);
    }
  }
}
