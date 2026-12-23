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
package dev.sigstore.sandbox.modular;

import dev.sigstore.KeylessSigner;
import dev.sigstore.common.json.GsonChecked;
import dev.sigstore.http.HttpParams;
import dev.sigstore.trustroot.tuf.SigstoreTufClient;
import dev.sigstore.tuf.RootProvider;
import java.io.IOException;

public class Main {
  public static void main(String[] args) throws IOException {
    System.out.println(KeylessSigner.class.getName());
    System.out.println(GsonChecked.class.getName());
    System.out.println(RootProvider.class.getName());
    System.out.println(HttpParams.class.getName());

    Module sigstoreModule = SigstoreTufClient.class.getModule();
    Module tufModule = RootProvider.class.getModule();
    if (!"dev.sigstore".equals(sigstoreModule.getName())
        || !"dev.sigstore.tuf".equals(tufModule.getName())) {
      throw new AssertionError(
          "Unexpected module names: " + sigstoreModule.getName() + ", " + tufModule.getName());
    }

    String prodRoot = SigstoreTufClient.publicGoodRootProvider().get();
    String stagingRoot = SigstoreTufClient.stagingRootProvider().get();
    String v2StagingRoot = SigstoreTufClient.v2StagingRootProvider().get();
    if (prodRoot.isEmpty()
        || stagingRoot.isEmpty()
        || v2StagingRoot.isEmpty()
        || prodRoot.equals(stagingRoot)
        || prodRoot.equals(v2StagingRoot)
        || stagingRoot.equals(v2StagingRoot)) {
      throw new AssertionError(
          "Bundled prod, staging, and v2 staging roots must be non-empty and distinct");
    }
  }
}
