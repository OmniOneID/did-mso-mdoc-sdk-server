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

import COSE.*;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.ECParameterSpec;
import java.time.Instant;
import java.util.*;

import com.upokecenter.cbor.CBORObject;
import java.util.logging.Logger;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.util.encoders.Hex;
import org.omnione.did.mdoc.datamodel.IssuerSignedDocument;
import org.omnione.did.mdoc.exception.MdocException;
import org.omnione.did.mdoc.util.KeyUtil;
import org.omnione.did.mdoc.constant.MdocConstants;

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

    private static final String HEADER_TYPE = "mso-mdoc";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private final PrivateKey issuerPrivateKey;
    private final String keyAlgorithm;
    private final String issuer;
    private final String issuerKid;
    private final CompactSigner compactSigner;
    private final List<String> issuerX5cChain;

    /**
     * Creates an OID4VCIssuer with the issuer's private key and DID-based key identifier.
     *
     * @param issuerPrivateKey the issuer's private key for COSE_Sign1 signing
     * @param issuerKid        the issuer's key identifier in DID URL format (e.g., "did:omn:issuer#assert")
     */
    public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuerKid) {
      validateNotNull(issuerPrivateKey, "Issuer private key");
      validateNotEmpty(issuerKid, "Issuer KID");

      this.issuerPrivateKey = issuerPrivateKey;
      this.compactSigner = null;
      this.keyAlgorithm = null;
      this.issuer = extractPureDid(issuerKid);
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
      validateNotNull(issuerX5cChain, "Issuer X5C chain");
      if (issuerX5cChain.isEmpty()) {
        throw new MdocException("Issuer X5C chain cannot be empty");
      }

      this.issuerPrivateKey = issuerPrivateKey;
      this.compactSigner = null;
      this.keyAlgorithm = null;
      this.issuer = extractPureDid(issuer);
      this.issuerKid = null;
      this.issuerX5cChain = issuerX5cChain;
    }

    /**
     * Creates an OID4VCIssuer with a wallet-based CompactSigner and key identifier.
     *
     * @param compactSigner the wallet/HSM-based signing interface
     * @param issuerKid     the issuer's key identifier in DID URL format
     * @param keyAlgorithm  the signing key algorithm (e.g., "Secp256r1")
     */
    public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm) {
      String splitKeyId = issuerKid.split("#")[1];

      validateNotNull(compactSigner, "CompactSigner");
      validateNotEmpty(splitKeyId, "Key ID");
      validateNotEmpty(keyAlgorithm, "Key Algorithm");
      validateNotEmpty(issuerKid, "Issuer KID");

      this.issuerPrivateKey = null;
      this.compactSigner = compactSigner;
      this.keyAlgorithm = keyAlgorithm;
      this.issuer = extractPureDid(issuerKid);
      this.issuerKid = splitKeyId;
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
    public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm, String issuer, List<String> issuerX5cChain) {
        String splitKeyId = issuerKid.split("#")[1];

      validateNotNull(compactSigner, "CompactSigner");
      validateNotEmpty(splitKeyId, "Key ID");
      validateNotEmpty(keyAlgorithm, "Key Algorithm");
      validateNotEmpty(issuer, "Issuer");
      validateNotNull(issuerX5cChain, "Issuer X5C chain");
      if (issuerX5cChain.isEmpty()) {
        throw new MdocException("Issuer X5C chain cannot be empty");
      }

      this.issuerPrivateKey = null;
      this.compactSigner = compactSigner;
      this.keyAlgorithm = keyAlgorithm;
      this.issuer = extractPureDid(issuer);
      this.issuerKid = splitKeyId;
      this.issuerX5cChain = issuerX5cChain;
    }

    /**
     * Issues an mDoc credential using CompactSigner with the holder's EC public key.
     *
     * @param credentialType the document type (e.g., "eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1.mDL")
     * @param subjectClaims  map of element identifiers to values
     * @param holderPublicKey the holder's EC public key for deviceKeyInfo
     * @return Base64URL-encoded IssuerSigned CBOR
     * @throws Exception if credential issuance fails
     */
    public String issueCredential(String credentialType,
        Map<String, Object> subjectClaims,
        PublicKey holderPublicKey) throws Exception {
        return generateMdoc(subjectClaims, createDeviceKeyInfo((ECPublicKey) holderPublicKey), compactSigner, issuerKid, issuerX5cChain, credentialType);
    }

    /**
     * Issues an mDoc credential using direct PrivateKey with the holder's EC public key.
     *
     * @param credentialType the document type
     * @param subjectClaims  map of element identifiers to values
     * @param holderPublicKey the holder's EC public key for deviceKeyInfo
     * @param isPrivateKey    flag to select PrivateKey signing mode
     * @return Base64URL-encoded IssuerSigned CBOR
     * @throws Exception if credential issuance fails
     */
    public String issueCredential(String credentialType,
                                  Map<String, Object> subjectClaims,
                                  PublicKey holderPublicKey,
                                  boolean isPrivateKey) throws Exception {
        return generateMdoc(subjectClaims, createDeviceKeyInfo((ECPublicKey) holderPublicKey), issuerPrivateKey, issuerX5cChain, credentialType);
    }

    /**
     * Issues an mDoc credential using CompactSigner with the holder's JWK.
     *
     * @param credentialType the document type
     * @param subjectClaims  map of element identifiers to values
     * @param holderJwk      the holder's public key in JWK format (must contain "kty", "x", "y")
     * @return Base64URL-encoded IssuerSigned CBOR
     * @throws Exception if credential issuance fails
     */
    public String issueCredential(String credentialType,
        Map<String, Object> subjectClaims,
        Map<String, Object> holderJwk) throws Exception {

      validateJwk(holderJwk);
      return generateMdoc(subjectClaims, createDeviceKeyInfo(holderJwk), compactSigner, issuerKid, issuerX5cChain, credentialType);
    }


    /**
     * Issues an mDoc credential using direct PrivateKey with the holder's JWK.
     *
     * @param credentialType the document type
     * @param subjectClaims  map of element identifiers to values
     * @param holderJwk      the holder's public key in JWK format
     * @param isPrivateKey   flag to select PrivateKey signing mode
     * @return Base64URL-encoded IssuerSigned CBOR
     * @throws Exception if credential issuance fails
     */
    public String issueCredential(String credentialType,
                                  Map<String, Object> subjectClaims,
                                  Map<String, Object> holderJwk,
                                  boolean isPrivateKey) throws Exception {

        validateJwk(holderJwk);
        return generateMdoc(subjectClaims, createDeviceKeyInfo(holderJwk), issuerPrivateKey, issuerX5cChain, credentialType);
    }

    public String issueCredential(String credentialType,
        Map<String, Object> subjectClaims,
        List<String> holderX5cChain) throws MdocException {

      return "";
    }

  //  public String issueCredential(String credentialType,
  //      Map<String, Object> subjectClaims,
  //      DisclosureFrame disclosureFrame,
  //      List<String> holderX5cChain) throws MdocException {
  //
  //    return buildAndSerialize(builder, null);
  //  }



    /**
     * Generates an mDoc credential using CompactSigner for wallet-based signing.
     *
     * @param claims          map of element identifiers to values
     * @param deviceKeyInfo   CBOR deviceKeyInfo structure containing the holder's public key
     * @param compactSigner   wallet/HSM-based signer
     * @param issuerKid       issuer's key identifier
     * @param issuerX5cChain  X.509 certificate chain
     * @param credentialType  document type
     * @return Base64URL-encoded IssuerSigned CBOR
     * @throws Exception if generation fails
     */
    public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain, String credentialType) throws Exception {
        String docType = "";
        String namespace = "";
        if(credentialType.equals(MdocConstants.DocType.EUDI_PID_1)) {
            docType = MdocConstants.DocType.EUDI_PID_1;
            namespace = MdocConstants.Namespace.EUDI_PID_1;
        } else if(credentialType.equals(MdocConstants.DocType.ISO_18013_5_1_MDL)) {
            docType = MdocConstants.DocType.ISO_18013_5_1_MDL;
            namespace = MdocConstants.Namespace.ISO_18013_5_1;
        }

        IssuerSignedDocument mdocItems = prepareTaggedMso(docType, namespace, claims, deviceKeyInfo);
        CBORObject issuerAuthObj = signMsoByWallet(mdocItems.getTaggedMsoBytes(), compactSigner, issuerKid, issuerX5cChain);
      return finalizeMdoc(namespace, mdocItems.getIssuerSignedItems(), issuerAuthObj);
    }


    public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, PrivateKey issuerPrivateKey, List<String> issuerX5cChain, String credentialType) throws Exception {
        String docType = "";
        String namespace = "";
        if(credentialType.equals(MdocConstants.DocType.EUDI_PID_1)) {
            docType = MdocConstants.DocType.EUDI_PID_1;
            namespace = MdocConstants.Namespace.EUDI_PID_1;
        } else if(credentialType.equals(MdocConstants.DocType.ISO_18013_5_1_MDL)) {
            docType = MdocConstants.DocType.ISO_18013_5_1_MDL;
            namespace = MdocConstants.Namespace.ISO_18013_5_1;
        }

        IssuerSignedDocument mdocItems = prepareTaggedMso(docType, namespace, claims, deviceKeyInfo);
        CBORObject issuerAuthObj = signMsoByPrivateKey(mdocItems.getTaggedMsoBytes(), issuerPrivateKey, issuerX5cChain);
        return finalizeMdoc(namespace, mdocItems.getIssuerSignedItems(), issuerAuthObj);
    }

    private static CBORObject createDeviceKeyInfo(ECPublicKey publicKey) throws Exception {
        CBORObject info = CBORObject.NewMap();
        info.Add(MdocConstants.DeviceKeyInfo.DEVICE_KEY, new OneKey(publicKey, null).AsCBOR());
        return info;
    }

    /**
     * Creates a CBOR deviceKeyInfo structure from a JWK map.
     * Maps JWK curve names (P-256, P-384, P-521) to COSE curve identifiers (1, 2, 3).
     */
    private static CBORObject createDeviceKeyInfo(Map<String, Object> proofJwk) {
      CBORObject deviceKey = CBORObject.NewMap();
      deviceKey.Add(1, 2); // kty: EC2
      String crv = proofJwk.getOrDefault("crv", "P-256").toString();
      if ("P-256".equals(crv)) deviceKey.Add(-1, 1);
      else if ("P-384".equals(crv)) deviceKey.Add(-1, 2);
      else if ("P-521".equals(crv)) deviceKey.Add(-1, 3);
      deviceKey.Add(-2, java.util.Base64.getUrlDecoder().decode(proofJwk.get("x").toString()));
      deviceKey.Add(-3, java.util.Base64.getUrlDecoder().decode(proofJwk.get("y").toString()));
      CBORObject info = CBORObject.NewMap();
      info.Add(MdocConstants.DeviceKeyInfo.DEVICE_KEY, deviceKey);
      return info;
    }

    private static IssuerSignedDocument prepareTaggedMso(String docType, String namespace, Map<String, Object> claims, CBORObject deviceKeyInfo) throws Exception {

        MessageDigest sha256 = MessageDigest.getInstance(MdocConstants.Mso.SHA_256);
        SecureRandom random = new SecureRandom();

        List<CBORObject> issuerSignedItems = new ArrayList<>();
        Map<Integer, byte[]> digestMap = new HashMap<>();
        int digestId = 0;
        for (Map.Entry<String, Object> entry : claims.entrySet()) {
          byte[] salt = new byte[16]; random.nextBytes(salt);
            CBORObject item = CBORObject.NewMap();
            item.Add(MdocConstants.IssuerSignedItem.DIGEST_ID, digestId);
            item.Add(MdocConstants.IssuerSignedItem.RANDOM, salt);
            item.Add(MdocConstants.IssuerSignedItem.ELEMENT_IDENTIFIER, entry.getKey());
            item.Add(MdocConstants.IssuerSignedItem.ELEMENT_VALUE, prepareMdocValue(entry.getKey(), entry.getValue()));

            CBORObject itemByteString = CBORObject.FromObject(item.EncodeToBytes());
            itemByteString = itemByteString.WithTag(24);
            byte[] taggedItemBytes = itemByteString.EncodeToBytes();
            digestMap.put(digestId++, sha256.digest(taggedItemBytes));
            issuerSignedItems.add(itemByteString);
        }

        CBORObject mso = CBORObject.NewMap();
        mso.Add(MdocConstants.Mso.VERSION, MdocConstants.Mso.VERSION_1_0);
        mso.Add(MdocConstants.Mso.DIGEST_ALGORITHM, MdocConstants.Mso.SHA_256);
        mso.Add(MdocConstants.Mso.DOC_TYPE, docType);
        CBORObject nsDigests = CBORObject.NewMap();
        CBORObject digests = CBORObject.NewMap();
        digestMap.forEach(digests::Add);
        nsDigests.Add(namespace, digests);
        mso.Add(MdocConstants.Mso.VALUE_DIGESTS, nsDigests);
        mso.Add(MdocConstants.Mso.DEVICE_KEY_INFO, deviceKeyInfo);
        CBORObject validityInfo = CBORObject.NewMap();
        Date now = Date.from(Instant.now());
        validityInfo.Add(MdocConstants.ValidityInfo.SIGNED, CBORObject.FromObject(now));
        validityInfo.Add(MdocConstants.ValidityInfo.VALID_FROM, CBORObject.FromObject(now));
        validityInfo.Add(MdocConstants.ValidityInfo.VALID_UNTIL, CBORObject.FromObject(Date.from(Instant.now().plusSeconds(3600L*24*365))));
        mso.Add(MdocConstants.Mso.VALIDITY_INFO, validityInfo);

        byte[] taggedMsoBytes = CBORObject.FromObject(mso.EncodeToBytes()).WithTag(24).EncodeToBytes();
        return new IssuerSignedDocument(taggedMsoBytes, issuerSignedItems);
    }

    private static CBORObject prepareMdocValue(String key, Object value) {
        if (value instanceof Map) {
          CBORObject map = CBORObject.NewMap();
          for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
            map.Add(entry.getKey().toString(), prepareMdocValue(entry.getKey().toString(), entry.getValue()));
          }
          return map;
        } else if (value instanceof List) {
          CBORObject list = CBORObject.NewArray();
          for (Object item : (List<?>) value) list.Add(prepareMdocValue(null, item));
          return list;
        } else {
          CBORObject cborValue = CBORObject.FromObject(value);
          if ("birth_date".equals(key)) return cborValue.WithTag(1004);
          if ("issue_date".equals(key) || "expiry_date".equals(key)) return cborValue.WithTag(0);
          return cborValue;
        }
    }


    private static CBORObject signMsoByPrivateKey(byte[] msoBytes, PrivateKey issuerPrivateKey, List<String> issuerX5cChain) throws Exception {
        Sign1Message msg = new Sign1Message();
        msg.addAttribute(CBORObject.FromObject(1), CBORObject.FromObject(-7), Attribute.PROTECTED);
        CBORObject x5c = getX5cChain(issuerX5cChain);
        msg.addAttribute(CBORObject.FromObject(33), x5c, Attribute.UNPROTECTED);
        msg.SetContent(msoBytes);
        msg.sign(new OneKey(null, issuerPrivateKey));
        CBORObject obj = CBORObject.DecodeFromBytes(msg.EncodeToBytes());
        return obj.isTagged() ? obj.Untag() : obj;
    }
    private static CBORObject signMsoByWallet(byte[] msoBytes, CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain) throws Exception {
        Sign1Message msg = new Sign1Message();
        msg.addAttribute(CBORObject.FromObject(1), CBORObject.FromObject(-7), Attribute.PROTECTED);
        CBORObject x5c = getX5cChain(issuerX5cChain);
        msg.addAttribute(CBORObject.FromObject(33), x5c, Attribute.UNPROTECTED);
        msg.SetContent(msoBytes);

        CBORObject tbsArray = CBORObject.NewArray();
        tbsArray.Add(MdocConstants.Cose.SIGNATURE1);
        byte[] protectedBytes = msg.getProtectedAttributes().EncodeToBytes();
        tbsArray.Add(protectedBytes);
        tbsArray.Add(new byte[0]);
        tbsArray.Add(msg.GetContent());

        byte[] tbsEncoded = tbsArray.EncodeToBytes();
        byte[] tbsHash = MessageDigest.getInstance(MdocConstants.Mso.SHA_256).digest(tbsEncoded);

        byte[] signatureBytes = compactSigner.sign(issuerKid, tbsHash);

        signatureBytes = refineSignatureAdvanced(signatureBytes, tbsHash, getIssuerCertByte(issuerX5cChain));
//        System.out.println(">>> [Sign] Final Raw Signature (Hex): " + Hex.toHexString(signatureBytes));

        CBORObject coseSign1 = CBORObject.NewArray();
        coseSign1.Add(protectedBytes);
        coseSign1.Add(msg.getUnprotectedAttributes());
        coseSign1.Add(msg.GetContent());
        coseSign1.Add(signatureBytes);
        return coseSign1;
    }

    private String finalizeMdoc(String nameSpaces, List<CBORObject> issuerSignedItems, CBORObject issuerAuthObj) throws Exception {
        // verify issuerAuthBytes - test
//        byte[] issuerAuthBytes = issuerAuthObj.EncodeToBytes();
//        verifySignature(issuerAuthBytes);

        CBORObject issuerSigned = CBORObject.NewMap();
        CBORObject nameSpacesMap = CBORObject.NewMap();
        nameSpacesMap.Add(nameSpaces, CBORObject.FromObject(issuerSignedItems));
        issuerSigned.Add(MdocConstants.IssuerSigned.ISSUER_AUTH, issuerAuthObj);
        issuerSigned.Add(MdocConstants.IssuerSigned.NAME_SPACES, nameSpacesMap);

        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(issuerSigned.EncodeToBytes());
    }

    private static CBORObject getX5cChain(List<String> issuerX5cChain) {
        if (issuerX5cChain != null && issuerX5cChain.size() > 1) {
            CBORObject x5c = CBORObject.NewArray();
            for (String certBase64 : issuerX5cChain) {
                byte[] certBytes = Base64.getDecoder().decode(certBase64);
                x5c.Add(CBORObject.FromObject(certBytes));
            }
            return x5c;
        }
        else if (issuerX5cChain != null && !issuerX5cChain.isEmpty()) {
            byte[] certBytes = Base64.getDecoder().decode(issuerX5cChain.getFirst());
            return CBORObject.FromObject(certBytes);
        }

        return null;
    }

    private static byte[] getIssuerCertByte(List<String> issuerX5cChain) {
        if (issuerX5cChain != null && !issuerX5cChain.isEmpty()) {
            return Base64.getDecoder().decode(issuerX5cChain.getFirst());
        }
        return null;
    }


    /**
     * Refines the signature format from CompactSigner to IEEE P1363 raw R||S (64 bytes).
     * Handles various signature formats: 64-byte R||S, 65-byte (with recovery byte),
     * DER-encoded, and Base64-encoded signatures.
     */
    private static byte[] refineSignatureAdvanced(byte[] sig, byte[] tbsHash, byte[] certBytes) throws Exception {
        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
        java.security.cert.X509Certificate cert = (java.security.cert.X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(certBytes));
        ECPublicKey pubKey = (ECPublicKey) cert.getPublicKey();

        // 1. If 64 bytes, try R|S and S|R
        if (sig.length == 64) {
            if (manualVerifyRaw(tbsHash, sig, pubKey)) return sig;
            byte[] swapped = swapRS(sig);
            if (manualVerifyRaw(tbsHash, swapped, pubKey)) {
                log.fine("Swapped R/S order to match verification");
                return swapped;
            }
            return sig;
        }

        // 2. If 65 bytes, try all cuts and swaps
        if (sig.length == 65) {
            byte[] r1 = new byte[64]; System.arraycopy(sig, 0, r1, 0, 64);
            byte[] r2 = new byte[64]; System.arraycopy(sig, 1, r2, 0, 64);

            if (manualVerifyRaw(tbsHash, r1, pubKey)) return r1;
            if (manualVerifyRaw(tbsHash, swapRS(r1), pubKey)) return swapRS(r1);
            if (manualVerifyRaw(tbsHash, r2, pubKey)) return r2;
            if (manualVerifyRaw(tbsHash, swapRS(r2), pubKey)) return swapRS(r2);

            log.warning("65-byte signature failed all permutations. Defaulting to first 64 bytes [R|S].");
            return r1;
        }

        // 3. Handle DER or Base64
        if (sig.length > 65) {
            if (sig[0] == 0x30) return derToRaw(sig);
            try {
                String sigStr = new String(sig, StandardCharsets.US_ASCII).trim();
                byte[] decoded = (sigStr.contains("-") || sigStr.contains("_")) ?
                        java.util.Base64.getUrlDecoder().decode(sigStr) : java.util.Base64.getDecoder().decode(sigStr);
                return refineSignatureAdvanced(decoded, tbsHash, certBytes);
            } catch (Exception ignored) {}
        }
        return sig;
    }

    private static boolean manualVerifyRaw(byte[] hash, byte[] rawSig, ECPublicKey pubKey) {
        try {
            if (rawSig.length != 64) return false;
            byte[] r = new byte[32]; System.arraycopy(rawSig, 0, r, 0, 32);
            byte[] s = new byte[32]; System.arraycopy(rawSig, 32, s, 0, 32);
            byte[] der = new org.bouncycastle.asn1.DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{
                    new ASN1Integer(new java.math.BigInteger(1, r)), new ASN1Integer(new java.math.BigInteger(1, s))
            }).getEncoded();

            Signature sig = Signature.getInstance("NONEwithECDSA", "BC");
            sig.initVerify(pubKey);
            sig.update(hash);
            return sig.verify(der);
        } catch (Exception e) { return false; }
    }

    private static byte[] derToRaw(byte[] der) throws Exception {
        org.bouncycastle.asn1.ASN1Sequence seq = org.bouncycastle.asn1.ASN1Sequence.getInstance(der);
        org.bouncycastle.asn1.ASN1Integer r = (org.bouncycastle.asn1.ASN1Integer) seq.getObjectAt(0);
        org.bouncycastle.asn1.ASN1Integer s = (org.bouncycastle.asn1.ASN1Integer) seq.getObjectAt(1);

        byte[] rBytes = r.getValue().toByteArray();
        byte[] sBytes = s.getValue().toByteArray();

        byte[] raw = new byte[64];

        // Copy R
        int rLen = rBytes.length;
        if (rLen > 32) {
            System.arraycopy(rBytes, rLen - 32, raw, 0, 32);
        } else {
            System.arraycopy(rBytes, 0, raw, 32 - rLen, rLen);
        }

        // Copy S
        int sLen = sBytes.length;
        if (sLen > 32) {
            System.arraycopy(sBytes, sLen - 32, raw, 32, 32);
        } else {
            System.arraycopy(sBytes, 0, raw, 64 - sLen, sLen);
        }

        return raw;
    }

    private static byte[] swapRS(byte[] sig) {
        byte[] swapped = new byte[64];
        System.arraycopy(sig, 0, swapped, 32, 32);
        System.arraycopy(sig, 32, swapped, 0, 32);
        return swapped;
    }




    public boolean verifySignature(byte[] issuerAuthBytes) {
        try {
            String publicKey= "Ay/5wNs8D1oX+FDRYgnJUmZ/Ovnff+/73G8LD53+m1tk";

            PublicKey publicKeyObject = KeyUtil.getPublicKeyObject(KeyUtil.unCompressPublicKey(org.bouncycastle.util.encoders.Base64.decode(publicKey)));
            // Convert bytes to COSE Sign1 message object
            Sign1Message msg = (Sign1Message) Message.DecodeFromBytes(issuerAuthBytes, MessageTag.Sign1);

            // Convert public key to OneKey object for verification
            OneKey key = new OneKey(publicKeyObject, null);

            // Internally hashes [Protected Header + Payload(MSO) + External AAD] and compares with signature
            boolean isValid = msg.validate(key);

            log.info("IssuerAuth signature verification result: " + (isValid ? "Pass" : "Fail"));
            return isValid;

        } catch (CoseException e) {
            log.severe("IssuerAuth signature verification error: " + e.getMessage());
            return false;
        }
    }

  private static void validateJwk(Map<String, Object> jwk) {
    validateNotNull(jwk, "Holder JWK");
    if (jwk.isEmpty()) {
      throw new MdocException("Holder JWK cannot be empty");
    }
    if (!jwk.containsKey("kty")) {
      throw new MdocException("Holder JWK must contain 'kty' field");
    }
  }

  private static void validateNotNull(Object value, String fieldName) {
    if (value == null) {
      throw new MdocException(fieldName + " cannot be null");
    }
  }

  private static void validateNotEmpty(String value, String fieldName) {
    if (value == null || value.trim().isEmpty()) {
      throw new MdocException(fieldName + " cannot be null or empty");
    }
  }

  /**
   * Extracts pure DID from a DID URL.
   * Examples:
   *   - "did:omn:issuer?version=1#assert" -> "did:omn:issuer"
   *   - "did:omn:issuer#assert" -> "did:omn:issuer"
   *   - "did:omn:issuer" -> "did:omn:issuer"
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
