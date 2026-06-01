/*
 * Copyright 2026 OmniOne.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.omnione.did.mdoc.core.oid4vci;

import org.junit.jupiter.api.Test;
import org.omnione.did.mdoc.exception.MdocException;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertThrows;

class OID4VCIssuerTest {

  @Test
  void unsupportedCredentialTypeFailsFast() throws Exception {
    KeyPair issuerKeyPair = generateKeyPair();
    KeyPair holderKeyPair = generateKeyPair();
    OID4VCIssuer issuer = new OID4VCIssuer(issuerKeyPair.getPrivate(), "did:omn:issuer");

    assertThrows(MdocException.class, () -> issuer.issueCredential("unsupported",
        new LinkedHashMap<>(), holderKeyPair.getPublic(), true));
  }

  @Test
  void compactSignerKidRequiresFragment() {
    CompactSigner signer = (keyId, hash) -> new byte[64];

    assertThrows(MdocException.class, () -> new OID4VCIssuer(signer, "did:omn:issuer",
        "Secp256r1"));
  }

  @Test
  void holderJwkRequiresEcCoordinates() throws Exception {
    KeyPair issuerKeyPair = generateKeyPair();
    OID4VCIssuer issuer = new OID4VCIssuer(issuerKeyPair.getPrivate(), "did:omn:issuer");
    Map<String, Object> holderJwk = Map.of("kty", "EC");

    assertThrows(MdocException.class, () -> issuer.issueCredential("unsupported",
        new LinkedHashMap<>(), holderJwk, true));
  }

  private static KeyPair generateKeyPair() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    return kpg.generateKeyPair();
  }
}
