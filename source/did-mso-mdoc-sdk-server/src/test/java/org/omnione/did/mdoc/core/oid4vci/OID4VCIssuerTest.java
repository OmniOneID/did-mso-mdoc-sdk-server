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

import COSE.Message;
import COSE.MessageTag;
import COSE.OneKey;
import COSE.Sign1Message;
import com.upokecenter.cbor.CBORObject;
import org.junit.jupiter.api.Test;
import org.omnione.did.mdoc.constant.MdocConstants;
import org.omnione.did.mdoc.exception.MdocException;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class OID4VCIssuerTest {

  @Test
  void customCredentialTypeIsUsedAsDocTypeAndNamespace() throws Exception {
    KeyPair issuerKeyPair = generateKeyPair();
    KeyPair holderKeyPair = generateKeyPair();
    OID4VCIssuer issuer = new OID4VCIssuer(issuerKeyPair.getPrivate(), "did:omn:issuer");
    String customType = "org.omnione.pid.1";

    String encoded = issuer.issueCredential(customType,
        new LinkedHashMap<>(), holderKeyPair.getPublic(), true);

    CBORObject issuerSigned = CBORObject.DecodeFromBytes(
        Base64.getUrlDecoder().decode(encoded));
    CBORObject issuerAuth = issuerSigned.get(MdocConstants.IssuerSigned.ISSUER_AUTH);
    Sign1Message signed = (Sign1Message) Message.DecodeFromBytes(
        issuerAuth.EncodeToBytes(), MessageTag.Sign1);
    CBORObject taggedMso = CBORObject.DecodeFromBytes(signed.GetContent());
    CBORObject mso = CBORObject.DecodeFromBytes(taggedMso.GetByteString());

    assertEquals(customType, mso.get(MdocConstants.Mso.DOC_TYPE).AsString());
    assertTrue(issuerSigned.get(MdocConstants.IssuerSigned.NAME_SPACES)
        .ContainsKey(customType));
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

  @Test
  void msoExtensionsAreEmbeddedInSignedMsoNotNamespace() throws Exception {
    KeyPair issuerKeyPair = generateKeyPair();
    KeyPair holderKeyPair = generateKeyPair();
    OID4VCIssuer issuer = new OID4VCIssuer(
        issuerKeyPair.getPrivate(), "did:omn:issuer#assert");
    Map<String, Object> status = Map.of("status_list", Map.of(
        "uri", "https://issuer.example/status/1", "idx", 12L));

    String encoded = issuer.issueCredential(
        MdocConstants.DocType.EUDI_PID_1,
        Map.of("given_name", "Alice"), holderKeyPair.getPublic(), true,
        Map.of("status", status));

    CBORObject issuerSigned = CBORObject.DecodeFromBytes(
        Base64.getUrlDecoder().decode(encoded));
    CBORObject issuerAuth = issuerSigned.get(MdocConstants.IssuerSigned.ISSUER_AUTH);
    Sign1Message signed = (Sign1Message) Message.DecodeFromBytes(
        issuerAuth.EncodeToBytes(), MessageTag.Sign1);
    assertTrue(signed.validate(new OneKey(issuerKeyPair.getPublic(), null)));

    CBORObject taggedMso = CBORObject.DecodeFromBytes(signed.GetContent());
    CBORObject mso = CBORObject.DecodeFromBytes(taggedMso.GetByteString());
    assertEquals("https://issuer.example/status/1",
        mso.get("status").get("status_list").get("uri").AsString());
    assertEquals(12L, mso.get("status").get("status_list").get("idx").AsInt64Value());

    CBORObject namespaces = issuerSigned.get(MdocConstants.IssuerSigned.NAME_SPACES);
    assertFalse(namespaces.toString().contains("status_list"));
  }

  @Test
  void msoExtensionsCannotReplaceReservedFields() throws Exception {
    KeyPair issuerKeyPair = generateKeyPair();
    KeyPair holderKeyPair = generateKeyPair();
    OID4VCIssuer issuer = new OID4VCIssuer(
        issuerKeyPair.getPrivate(), "did:omn:issuer#assert");

    assertThrows(MdocException.class, () -> issuer.issueCredential(
        MdocConstants.DocType.EUDI_PID_1, Map.of(), holderKeyPair.getPublic(), true,
        Map.of(MdocConstants.Mso.DOC_TYPE, "replacement")));
  }

  private static KeyPair generateKeyPair() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    return kpg.generateKeyPair();
  }
}
