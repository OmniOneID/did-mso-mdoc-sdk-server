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

import COSE.CoseException;
import COSE.Message;
import COSE.MessageTag;
import COSE.OneKey;
import COSE.Sign1Message;
import com.upokecenter.cbor.CBORObject;
import org.omnione.did.mdoc.datamodel.IssuerSignedDocument;
import org.omnione.did.mdoc.exception.MdocException;
import org.omnione.did.mdoc.util.KeyUtil;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;

/**
 * Issues mDoc credentials following OID4VCI (OpenID for Verifiable Credential Issuance) protocol.
 *
 * <p>Supports issuing ISO/IEC 18013-5 mDoc credentials for EUDI PID and mDL document types.
 * Credentials are structured as CBOR IssuerSigned containing:</p>
 * <ul>
 *   <li>IssuerAuth - COSE_Sign1 signed MSO (Mobile Security Object) with value digests</li>
 *   <li>NameSpaces - tagged IssuerSignedItems with element identifiers and values</li>
 * </ul>
 *
 * <p>Two signing modes are supported:</p>
 * <ul>
 *   <li>Direct signing with issuer's PrivateKey</li>
 *   <li>Wallet-based signing via {@link CompactSigner} functional interface</li>
 * </ul>
 *
 * @see CompactSigner
 */
public class OID4VCIssuer {

  private static final Logger log = Logger.getLogger(OID4VCIssuer.class.getName());

  private final PrivateKey issuerPrivateKey;
  private final String keyAlgorithm;
  private final String issuer;
  private final String issuerKid;
  private final String keyId;
  private final CompactSigner compactSigner;
  private final List<String> issuerX5cChain;
  private final MsoBuilder msoBuilder = new MsoBuilder();

  /**
   * Creates an OID4VCIssuer with the issuer's private key and DID-based key identifier.
   *
   * @param issuerPrivateKey the issuer's private key for COSE_Sign1 signing
   * @param issuerKid        the issuer's key identifier in DID URL format
   */
  public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuerKid) {
    validateNotNull(issuerPrivateKey, "Issuer private key");
    validateNotEmpty(issuerKid, "Issuer KID");

    this.issuerPrivateKey = issuerPrivateKey;
    this.compactSigner = null;
    this.keyAlgorithm = null;
    this.issuer = extractPureDid(issuerKid);
    this.keyId = null;
    this.issuerKid = issuerKid;
    this.issuerX5cChain = null;
  }

  /**
   * Creates an OID4VCIssuer with the issuer's private key and X.509 certificate chain.
   *
   * @param issuerPrivateKey the issuer's private key for COSE_Sign1 signing
   * @param issuer           the issuer identifier
   * @param issuerX5cChain   Base64-encoded X.509 certificate chain (leaf first)
   */
  public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuer, List<String> issuerX5cChain) {
    validateNotNull(issuerPrivateKey, "Issuer private key");
    validateNotEmpty(issuer, "Issuer");
    validateX5cChain(issuerX5cChain);

    this.issuerPrivateKey = issuerPrivateKey;
    this.compactSigner = null;
    this.keyAlgorithm = null;
    this.issuer = extractPureDid(issuer);
    this.keyId = null;
    this.issuerKid = null;
    this.issuerX5cChain = List.copyOf(issuerX5cChain);
  }

  /**
   * Creates an OID4VCIssuer with a wallet-based CompactSigner and key identifier.
   *
   * @param compactSigner the wallet/HSM-based signing interface
   * @param issuerKid     the issuer's key identifier in DID URL format
   * @param keyAlgorithm  the signing key algorithm
   */
  public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm) {
    validateNotNull(compactSigner, "CompactSigner");
    validateNotEmpty(issuerKid, "Issuer KID");
    validateNotEmpty(keyAlgorithm, "Key Algorithm");

    this.issuerPrivateKey = null;
    this.compactSigner = compactSigner;
    this.keyAlgorithm = keyAlgorithm;
    this.issuer = extractPureDid(issuerKid);
    this.keyId = extractKeyId(issuerKid);
    this.issuerKid = issuerKid;
    this.issuerX5cChain = null;
  }

  /**
   * Creates an OID4VCIssuer with a wallet-based CompactSigner and X.509 certificate chain.
   *
   * @param compactSigner  the wallet/HSM-based signing interface
   * @param issuerKid      the issuer's key identifier in DID URL format
   * @param keyAlgorithm   the signing key algorithm
   * @param issuer         the issuer identifier
   * @param issuerX5cChain Base64-encoded X.509 certificate chain (leaf first)
   */
  public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm,
                      String issuer, List<String> issuerX5cChain) {
    validateNotNull(compactSigner, "CompactSigner");
    validateNotEmpty(issuerKid, "Issuer KID");
    validateNotEmpty(keyAlgorithm, "Key Algorithm");
    validateNotEmpty(issuer, "Issuer");
    validateX5cChain(issuerX5cChain);

    this.issuerPrivateKey = null;
    this.compactSigner = compactSigner;
    this.keyAlgorithm = keyAlgorithm;
    this.issuer = extractPureDid(issuer);
    this.keyId = extractKeyId(issuerKid);
    this.issuerKid = issuerKid;
    this.issuerX5cChain = List.copyOf(issuerX5cChain);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                PublicKey holderPublicKey) throws Exception {
    return issueCredential(credentialType, subjectClaims, holderPublicKey, Map.of());
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                PublicKey holderPublicKey,
                                Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(subjectClaims, DeviceKeyInfoFactory.fromPublicKey(holderPublicKey),
        compactSigner, issuerKid, issuerX5cChain, credentialType, keyId, msoExtensions);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                PublicKey holderPublicKey, String didPublicKey) throws Exception {
    return issueCredential(credentialType, subjectClaims, holderPublicKey, didPublicKey, Map.of());
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                PublicKey holderPublicKey, String didPublicKey,
                                Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(subjectClaims, DeviceKeyInfoFactory.fromPublicKey(holderPublicKey),
        compactSigner, issuerKid, didPublicKey, credentialType, keyId, msoExtensions);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                PublicKey holderPublicKey, boolean isPrivateKey)
      throws Exception {
    return issueCredential(credentialType, subjectClaims, holderPublicKey, isPrivateKey, Map.of());
  }

  /**
   * Issues an mdoc with additional fields embedded directly in the signed Mobile Security Object.
   * Extension fields cannot replace standard MSO fields.
   */
  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                PublicKey holderPublicKey, boolean isPrivateKey,
                                Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(subjectClaims, DeviceKeyInfoFactory.fromPublicKey(holderPublicKey),
        issuerPrivateKey, issuerX5cChain, credentialType, msoExtensions);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                Map<String, Object> holderJwk) throws Exception {
    return issueCredential(credentialType, subjectClaims, holderJwk, Map.of());
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                Map<String, Object> holderJwk,
                                Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(subjectClaims, DeviceKeyInfoFactory.fromJwk(holderJwk), compactSigner,
        issuerKid, issuerX5cChain, credentialType, keyId, msoExtensions);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                Map<String, Object> holderJwk, String didPublicKey)
      throws Exception {
    return issueCredential(credentialType, subjectClaims, holderJwk, didPublicKey, Map.of());
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                Map<String, Object> holderJwk, String didPublicKey,
                                Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(subjectClaims, DeviceKeyInfoFactory.fromJwk(holderJwk), compactSigner,
        issuerKid, didPublicKey, credentialType, keyId, msoExtensions);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                Map<String, Object> holderJwk, boolean isPrivateKey)
      throws Exception {
    return issueCredential(credentialType, subjectClaims, holderJwk, isPrivateKey, Map.of());
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                Map<String, Object> holderJwk, boolean isPrivateKey,
                                Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(subjectClaims, DeviceKeyInfoFactory.fromJwk(holderJwk), issuerPrivateKey,
        issuerX5cChain, credentialType, msoExtensions);
  }

  public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
                                List<String> holderX5cChain) throws MdocException {
    throw new MdocException("Holder X5C based issuance is not implemented");
  }

  public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                             CompactSigner compactSigner, String issuerKid,
                             List<String> issuerX5cChain, String credentialType, String keyId)
      throws Exception {
    return generateMdoc(claims, deviceKeyInfo, compactSigner, issuerKid, issuerX5cChain,
        credentialType, keyId, Map.of());
  }

  public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                             CompactSigner compactSigner, String issuerKid,
                             List<String> issuerX5cChain, String credentialType, String keyId,
                             Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(claims, deviceKeyInfo,
        CoseIssuerAuthSigners.compactX5c(compactSigner, keyId, issuerX5cChain), credentialType,
        msoExtensions);
  }

  public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                             CompactSigner compactSigner, String issuerKid, String didPublicKey,
                             String credentialType, String keyId) throws Exception {
    return generateMdoc(claims, deviceKeyInfo, compactSigner, issuerKid, didPublicKey,
        credentialType, keyId, Map.of());
  }

  public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                             CompactSigner compactSigner, String issuerKid, String didPublicKey,
                             String credentialType, String keyId,
                             Map<String, Object> msoExtensions) throws Exception {
    return generateMdoc(claims, deviceKeyInfo,
        CoseIssuerAuthSigners.compactDid(compactSigner, keyId, issuerKid, didPublicKey),
        credentialType, msoExtensions);
  }

  public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                             PrivateKey issuerPrivateKey, List<String> issuerX5cChain,
                             String credentialType) throws Exception {
    return generateMdoc(claims, deviceKeyInfo, issuerPrivateKey, issuerX5cChain, credentialType,
        Map.of());
  }

  public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                             PrivateKey issuerPrivateKey, List<String> issuerX5cChain,
                             String credentialType, Map<String, Object> msoExtensions)
      throws Exception {
    return generateMdoc(claims, deviceKeyInfo,
        CoseIssuerAuthSigners.privateKey(issuerPrivateKey, issuerX5cChain), credentialType,
        msoExtensions);
  }

  private String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                              IssuerAuthSigner signer, String credentialType) throws Exception {
    return generateMdoc(claims, deviceKeyInfo, signer, credentialType, Map.of());
  }

  private String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
                              IssuerAuthSigner signer, String credentialType,
                              Map<String, Object> msoExtensions) throws Exception {
    DocumentProfile profile = DocumentProfile.fromCredentialType(credentialType);
    IssuerSignedDocument mdocItems = msoBuilder.prepare(
        profile, claims, deviceKeyInfo, msoExtensions);
    CBORObject issuerAuthObj = signer.sign(mdocItems.getTaggedMsoBytes());
    return msoBuilder.finalizeIssuerSigned(profile.namespace(), mdocItems.getIssuerSignedItems(),
        issuerAuthObj);
  }

  /**
   * Refines the signature format from CompactSigner to IEEE P1363 raw R||S (64 bytes)
   * using a DID Document verification method public key.
   *
   * <p>Use this overload when the issuer key is resolved from a DID Document
   * instead of an X.509 certificate chain.</p>
   */
  public static byte[] refineSignatureAdvanced(byte[] sig, byte[] tbsHash, String publicKey)
      throws Exception {
    return SignatureFormatUtil.refine(sig, tbsHash, publicKey);
  }

  /**
   * Verifies an IssuerAuth COSE_Sign1 object with a fixed development public key.
   *
   * @deprecated This method is retained for binary compatibility. Use verifier APIs with an
   * explicit trust anchor instead.
   */
  @Deprecated
  public boolean verifySignature(byte[] issuerAuthBytes) {
    try {
      String publicKey = "Ay/5wNs8D1oX+FDRYgnJUmZ/Ovnff+/73G8LD53+m1tk";
      PublicKey publicKeyObject = KeyUtil.getPublicKeyObject(
          KeyUtil.unCompressPublicKey(org.bouncycastle.util.encoders.Base64.decode(publicKey)));
      Sign1Message msg = (Sign1Message) Message.DecodeFromBytes(issuerAuthBytes, MessageTag.Sign1);
      boolean isValid = msg.validate(new OneKey(publicKeyObject, null));
      log.info("IssuerAuth signature verification result: " + (isValid ? "Pass" : "Fail"));
      return isValid;
    } catch (CoseException e) {
      log.severe("IssuerAuth signature verification error: " + e.getMessage());
      return false;
    }
  }

  static void validateNotNull(Object value, String fieldName) {
    if (value == null) {
      throw new MdocException(fieldName + " cannot be null");
    }
  }

  static void validateNotEmpty(String value, String fieldName) {
    if (value == null || value.trim().isEmpty()) {
      throw new MdocException(fieldName + " cannot be null or empty");
    }
  }

  private static void validateX5cChain(List<String> issuerX5cChain) {
    validateNotNull(issuerX5cChain, "Issuer X5C chain");
    if (issuerX5cChain.isEmpty()) {
      throw new MdocException("Issuer X5C chain cannot be empty");
    }
  }

  private static String extractKeyId(String issuerKid) {
    int fragmentIndex = issuerKid.indexOf('#');
    if (fragmentIndex < 0 || fragmentIndex == issuerKid.length() - 1) {
      throw new MdocException("Issuer KID must contain a key fragment");
    }
    return issuerKid.substring(fragmentIndex + 1);
  }

  /**
   * Extracts pure DID from a DID URL.
   * Examples:
   * - "did:omn:issuer?version=1#assert" -> "did:omn:issuer"
   * - "did:omn:issuer#assert" -> "did:omn:issuer"
   * - "did:omn:issuer" -> "did:omn:issuer"
   *
   * @param didUrl the DID URL which may contain query and/or fragment
   * @return the pure DID without query or fragment
   */
  private static String extractPureDid(String didUrl) {
    if (didUrl == null) {
      return null;
    }
    return didUrl.split("[?#]")[0];
  }
}
