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

import COSE.Attribute;
import COSE.OneKey;
import COSE.Sign1Message;
import com.upokecenter.cbor.CBORObject;
import org.omnione.did.mdoc.constant.MdocConstants;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.List;

final class CoseIssuerAuthSigners {

  private static final int COSE_HEADER_ALG = 1;
  private static final int COSE_HEADER_KID = 4;
  private static final int COSE_HEADER_X5CHAIN = 33;
  private static final int ES256 = -7;

  private CoseIssuerAuthSigners() {
  }

  static IssuerAuthSigner privateKey(PrivateKey privateKey, List<String> issuerX5cChain) {
    return taggedMsoBytes -> signWithPrivateKey(taggedMsoBytes, privateKey, issuerX5cChain);
  }

  static IssuerAuthSigner compactX5c(CompactSigner compactSigner, String keyId,
                                     List<String> issuerX5cChain) {
    return taggedMsoBytes -> signWithCompactSigner(taggedMsoBytes, compactSigner, keyId,
        x5cHeader(issuerX5cChain), SignatureReference.fromX5c(issuerX5cChain));
  }

  static IssuerAuthSigner compactDid(CompactSigner compactSigner, String keyId, String issuerKid,
                                     String didPublicKey) {
    return taggedMsoBytes -> signWithCompactSigner(taggedMsoBytes, compactSigner, keyId,
        kidHeader(issuerKid), SignatureReference.fromDidPublicKey(didPublicKey));
  }

  private static CBORObject signWithPrivateKey(byte[] taggedMsoBytes, PrivateKey privateKey,
                                               List<String> issuerX5cChain) throws Exception {
    OID4VCIssuer.validateNotNull(privateKey, "Issuer private key");

    Sign1Message msg = new Sign1Message();
    addAlgorithm(msg);
    addOptionalUnprotectedHeader(msg, COSE_HEADER_X5CHAIN, x5cHeader(issuerX5cChain).value());
    msg.SetContent(taggedMsoBytes);
    msg.sign(new OneKey(null, privateKey));

    CBORObject obj = CBORObject.DecodeFromBytes(msg.EncodeToBytes());
    return obj.isTagged() ? obj.Untag() : obj;
  }

  private static CBORObject signWithCompactSigner(byte[] taggedMsoBytes, CompactSigner compactSigner,
                                                  String keyId, HeaderValue unprotectedHeader,
                                                  SignatureReference signatureReference)
      throws Exception {
    OID4VCIssuer.validateNotNull(compactSigner, "CompactSigner");
    OID4VCIssuer.validateNotEmpty(keyId, "Key ID");

    Sign1Message msg = new Sign1Message();
    addAlgorithm(msg);
    addOptionalUnprotectedHeader(msg, unprotectedHeader.headerKey(), unprotectedHeader.value());
    msg.SetContent(taggedMsoBytes);

    byte[] protectedBytes = msg.getProtectedAttributes().EncodeToBytes();
    byte[] tbsHash = MessageDigest.getInstance(MdocConstants.Mso.SHA_256)
        .digest(buildToBeSigned(protectedBytes, msg.GetContent()));
    byte[] signatureBytes = compactSigner.sign(keyId, tbsHash);
    signatureBytes = signatureReference.refine(signatureBytes, tbsHash);

    CBORObject coseSign1 = CBORObject.NewArray();
    coseSign1.Add(protectedBytes);
    coseSign1.Add(msg.getUnprotectedAttributes());
    coseSign1.Add(msg.GetContent());
    coseSign1.Add(signatureBytes);
    return coseSign1;
  }

  private static void addAlgorithm(Sign1Message msg) throws Exception {
    msg.addAttribute(CBORObject.FromObject(COSE_HEADER_ALG), CBORObject.FromObject(ES256),
        Attribute.PROTECTED);
  }

  private static void addOptionalUnprotectedHeader(Sign1Message msg, int headerKey,
                                                  CBORObject value) throws Exception {
    if (value != null) {
      msg.addAttribute(CBORObject.FromObject(headerKey), value, Attribute.UNPROTECTED);
    }
  }

  private static byte[] buildToBeSigned(byte[] protectedBytes, byte[] content) {
    CBORObject tbsArray = CBORObject.NewArray();
    tbsArray.Add(MdocConstants.Cose.SIGNATURE1);
    tbsArray.Add(protectedBytes);
    tbsArray.Add(new byte[0]);
    tbsArray.Add(content);
    return tbsArray.EncodeToBytes();
  }

  private static HeaderValue x5cHeader(List<String> issuerX5cChain) {
    if (issuerX5cChain == null || issuerX5cChain.isEmpty()) {
      return new HeaderValue(COSE_HEADER_X5CHAIN, null);
    }
    if (issuerX5cChain.size() == 1) {
      return new HeaderValue(COSE_HEADER_X5CHAIN,
          CBORObject.FromObject(Base64.getDecoder().decode(issuerX5cChain.getFirst())));
    }

    CBORObject x5c = CBORObject.NewArray();
    for (String certBase64 : issuerX5cChain) {
      x5c.Add(CBORObject.FromObject(Base64.getDecoder().decode(certBase64)));
    }
    return new HeaderValue(COSE_HEADER_X5CHAIN, x5c);
  }

  private static HeaderValue kidHeader(String issuerKid) {
    OID4VCIssuer.validateNotEmpty(issuerKid, "Issuer KID");
    return new HeaderValue(COSE_HEADER_KID,
        CBORObject.FromObject(issuerKid.getBytes(StandardCharsets.UTF_8)));
  }


  private static HeaderValue kidHeader(String issuerKid, String publicKey) {
    OID4VCIssuer.validateNotEmpty(issuerKid, "Issuer KID");
    CBORObject kidObject = CBORObject.FromObject(issuerKid.getBytes(StandardCharsets.UTF_8));
    kidObject.Add(publicKey);
    return new HeaderValue(COSE_HEADER_KID,
            kidObject);
  }

  private record HeaderValue(int headerKey, CBORObject value) {
  }

  private interface SignatureReference {
    byte[] refine(byte[] signatureBytes, byte[] tbsHash) throws Exception;

    static SignatureReference fromX5c(List<String> issuerX5cChain) {
      OID4VCIssuer.validateNotNull(issuerX5cChain, "Issuer X5C chain");
      if (issuerX5cChain.isEmpty()) {
        throw new org.omnione.did.mdoc.exception.MdocException("Issuer X5C chain cannot be empty");
      }
      byte[] leafCert = Base64.getDecoder().decode(issuerX5cChain.getFirst());
      return (signatureBytes, tbsHash) -> SignatureFormatUtil.refine(signatureBytes, tbsHash,
          leafCert);
    }

    static SignatureReference fromDidPublicKey(String didPublicKey) {
      OID4VCIssuer.validateNotEmpty(didPublicKey, "DID public key");
      return (signatureBytes, tbsHash) -> SignatureFormatUtil.refine(signatureBytes, tbsHash,
          didPublicKey);
    }
  }
}
