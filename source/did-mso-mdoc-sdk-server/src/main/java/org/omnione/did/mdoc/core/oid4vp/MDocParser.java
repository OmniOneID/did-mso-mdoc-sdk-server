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

package org.omnione.did.mdoc.core.oid4vp;

import com.upokecenter.cbor.CBORObject;
import com.upokecenter.cbor.CBORType;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import org.omnione.did.mdoc.constant.MdocConstants;
import org.omnione.did.mdoc.exception.MdocErrorCode;
import org.omnione.did.mdoc.exception.MdocException;

/**
 * Utility class for parsing mDoc CBOR structures.
 *
 * <p>Provides static methods to decode, extract, and convert mDoc CBOR data including
 * DeviceResponse, Document, IssuerAuth (COSE_Sign1), MSO (Mobile Security Object),
 * X.509 certificate chains, and device keys.</p>
 *
 * <p>All methods handle CBOR tag 24 wrapping automatically.</p>
 *
 * @see MDocVerifier
 * @see OID4VPHandler
 */
public final class MDocParser {

  private static final Logger log = Logger.getLogger(MDocParser.class.getName());

  private MDocParser() {
  }

  /**
   * Decodes a Base64URL or standard Base64 encoded string.
   * Tries Base64URL first, falls back to standard Base64.
   *
   * @param input Base64URL or Base64 encoded string
   * @return decoded bytes, or null if both decodings fail
   */
  public static byte[] decodeBase64(String input) {
    try {
      return Base64.getUrlDecoder().decode(input);
    } catch (IllegalArgumentException e) {
      try {
        return Base64.getDecoder().decode(input);
      } catch (IllegalArgumentException e2) {
        return null;
      }
    }
  }

  /**
   * Decodes a Base64-encoded string to a DeviceResponse CBOR object.
   * Automatically unwraps CBOR tag 24 if present.
   *
   * @param mdocBase64 Base64URL or Base64 encoded mDoc data
   * @return decoded CBOR object
   * @throws MdocException if decoding or CBOR parsing fails
   */
  public static CBORObject decodeDeviceResponse(String mdocBase64) throws MdocException {
    byte[] decoded = decodeBase64(mdocBase64.trim());
    if (decoded == null) {
      throw new MdocException(MdocErrorCode.ERR_CODE_OID4VP_PARSE_FAILED.getMsg()
          + ": Failed to Base64 decode");
    }

    try {
      CBORObject cbor = CBORObject.DecodeFromBytes(decoded);
      if (cbor.isTagged() && cbor.getMostInnerTag().ToInt32Checked() == 24) {
        cbor = CBORObject.DecodeFromBytes(cbor.GetByteString());
      }
      return cbor;
    } catch (Exception e) {
      throw new MdocException(MdocErrorCode.ERR_CODE_OID4VP_PARSE_FAILED.getMsg()
          + ": " + e.getMessage(), e);
    }
  }

  /**
   * Extracts the first Document from a DeviceResponse.
   *
   * @param mdocBase64 Base64URL-encoded DeviceResponse
   * @return the first Document CBOR object
   * @throws MdocException if no documents are found in the DeviceResponse
   */
  public static CBORObject extractFirstDocument(String mdocBase64) throws MdocException {
    CBORObject deviceResponse = decodeDeviceResponse(mdocBase64);

    CBORObject documents = deviceResponse.get(MdocConstants.DeviceResponse.DOCUMENTS);
    if (documents == null || documents.getType() != CBORType.Array || documents.size() == 0) {
      throw new MdocException(MdocErrorCode.ERR_CODE_OID4VP_INVALID_CREDENTIAL.getMsg()
          + ": No documents in DeviceResponse");
    }

    return documents.get(0);
  }

  /**
   * Extracts the IssuerAuth (COSE_Sign1) from the first document in a DeviceResponse.
   *
   * @param mdocBase64 Base64URL-encoded DeviceResponse
   * @return the IssuerAuth CBOR array (COSE_Sign1 structure)
   * @throws MdocException if issuerSigned or issuerAuth is not found
   */
  static CBORObject extractIssuerAuth(String mdocBase64) throws MdocException {
    CBORObject document = extractFirstDocument(mdocBase64);

    CBORObject issuerSigned = document.get(MdocConstants.Document.ISSUER_SIGNED);
    if (issuerSigned == null) {
      throw new MdocException(MdocErrorCode.ERR_CODE_OID4VP_INVALID_CREDENTIAL.getMsg()
          + ": No issuerSigned found");
    }

    CBORObject issuerAuth = issuerSigned.get(MdocConstants.IssuerSigned.ISSUER_AUTH);
    if (issuerAuth == null || issuerAuth.getType() != CBORType.Array) {
      throw new MdocException(MdocErrorCode.ERR_CODE_OID4VP_INVALID_CREDENTIAL.getMsg()
          + ": No issuerAuth (COSE_Sign1) found");
    }

    return issuerAuth;
  }

  /**
   * Extracts the X.509 certificate chain (x5chain, COSE label 33) from a COSE_Sign1 structure.
   * Checks unprotected header first, then protected header.
   *
   * @param coseSign1 COSE_Sign1 CBOR array
   * @return list of DER-encoded certificate bytes, or null if not found
   */
  static List<byte[]> extractX5ChainFromCose(CBORObject coseSign1) {
    if (coseSign1 == null || coseSign1.size() < 4) {
      return null;
    }

    CBORObject unprotectedHeader = coseSign1.get(1);
    if (unprotectedHeader != null && unprotectedHeader.getType() == CBORType.Map) {
      CBORObject x5chainObj = unprotectedHeader.get(CBORObject.FromObject(33));
      if (x5chainObj != null) {
        return parseX5Chain(x5chainObj);
      }
    }

    try {
      CBORObject protectedHeaderBstr = coseSign1.get(0);
      if (protectedHeaderBstr != null) {
        CBORObject protectedHeader = CBORObject.DecodeFromBytes(
            protectedHeaderBstr.GetByteString());
        CBORObject x5chainObj = protectedHeader.get(CBORObject.FromObject(33));
        if (x5chainObj != null) {
          return parseX5Chain(x5chainObj);
        }
      }
    } catch (Exception e) {
      log.fine("Failed to extract x5chain from protected header: " + e.getMessage());
    }

    return null;
  }

  /**
   * Extracts the Mobile Security Object (MSO) from an IssuerAuth COSE_Sign1 payload.
   * Automatically handles tag 24 wrapping.
   *
   * @param issuerAuth COSE_Sign1 CBOR array
   * @return the MSO CBOR map
   * @throws MdocException if the payload is null or cannot be parsed
   */
  static CBORObject extractMSO(CBORObject issuerAuth) throws MdocException {
    CBORObject payloadObj = issuerAuth.get(2);
    if (payloadObj == null || payloadObj.isNull()) {
      throw new MdocException(MdocErrorCode.ERR_CODE_OID4VP_INVALID_CREDENTIAL.getMsg()
          + ": IssuerAuth payload is null");
    }

    byte[] payloadBytes = payloadObj.GetByteString();
    CBORObject mso = CBORObject.DecodeFromBytes(payloadBytes);
    if (mso.isTagged() && mso.getMostInnerTag().ToInt32Checked() == 24) {
      mso = CBORObject.DecodeFromBytes(mso.GetByteString());
    }

    return mso;
  }

  /**
   * Extracts the device public key (COSE_Key) from the MSO's deviceKeyInfo.
   *
   * @param mso the Mobile Security Object CBOR map
   * @return the deviceKey COSE_Key CBOR map, or null if not present
   */
  static CBORObject extractDeviceKey(CBORObject mso) {
    CBORObject deviceKeyInfo = mso.get(MdocConstants.Mso.DEVICE_KEY_INFO);
    if (deviceKeyInfo == null) {
      return null;
    }

    return deviceKeyInfo.get(MdocConstants.DeviceKeyInfo.DEVICE_KEY);
  }

  /**
   * Converts a CBOR object to its Java equivalent.
   *
   * <p>Mapping: TextString→String, Integer→Integer/Long, Boolean→Boolean,
   * ByteString→byte[], FloatingPoint→Double, Array→List, Map→LinkedHashMap.
   * Tagged values are untagged before conversion.</p>
   *
   * @param cbor the CBOR object to convert
   * @return the Java equivalent, or null if the input is null
   */
  static Object cborToJavaObject(CBORObject cbor) {
    if (cbor == null || cbor.isNull()) {
      return null;
    }
    if (cbor.isTagged()) {
      cbor = cbor.UntagOne();
    }
    return switch (cbor.getType()) {
      case TextString -> cbor.AsString();
      case Integer -> cbor.CanValueFitInInt32() ? cbor.AsInt32Value() : cbor.AsInt64Value();
      case Boolean -> cbor.isTrue();
      case ByteString -> cbor.GetByteString();
      case FloatingPoint -> cbor.AsDoubleValue();
      case Array -> {
        List<Object> list = new ArrayList<>();
        for (int i = 0; i < cbor.size(); i++) {
          list.add(cborToJavaObject(cbor.get(i)));
        }
        yield list;
      }
      case Map -> {
        Map<String, Object> map = new LinkedHashMap<>();
        for (CBORObject key : cbor.getKeys()) {
          map.put(key.AsString(), cborToJavaObject(cbor.get(key)));
        }
        yield map;
      }
      default -> cbor.toString();
    };
  }

  /**
   * Checks whether the given bytes represent a valid CBOR DeviceResponse.
   *
   * @param decoded raw bytes to check
   * @return true if the bytes can be decoded as a CBOR map containing a "documents" array
   */
  public static boolean isDeviceResponse(byte[] decoded) {
    try {
      CBORObject cbor = CBORObject.DecodeFromBytes(decoded);
      if (cbor.isTagged() && cbor.getMostInnerTag().ToInt32Checked() == 24) {
        cbor = CBORObject.DecodeFromBytes(cbor.GetByteString());
      }
      if (cbor.getType() != CBORType.Map) {
        return false;
      }
      CBORObject documents = cbor.get(MdocConstants.DeviceResponse.DOCUMENTS);
      return documents != null && documents.getType() == CBORType.Array && documents.size() > 0;
    } catch (Exception e) {
      return false;
    }
  }

  /**
   * Extracts the X.509 certificate chain from a Base64-encoded DeviceResponse.
   *
   * @param mdocBase64 Base64URL or Base64 encoded mDoc data
   * @return list of DER-encoded certificate bytes
   * @throws MdocException if parsing fails or no x5chain is found
   */
  public static List<byte[]> extractX5Chain(String mdocBase64) throws MdocException {
    CBORObject issuerAuth = extractIssuerAuth(mdocBase64);
    return extractX5ChainFromCose(issuerAuth);
  }

  /**
   * Extracts the device public key as raw CBOR bytes from a Base64-encoded DeviceResponse.
   *
   * @param mdocBase64 Base64URL or Base64 encoded mDoc data
   * @return CBOR-encoded COSE_Key bytes, or null if no device key is present
   * @throws MdocException if parsing fails
   */
  public static byte[] extractDeviceKeyBytes(String mdocBase64) throws MdocException {
    CBORObject issuerAuth = extractIssuerAuth(mdocBase64);
    CBORObject mso = extractMSO(issuerAuth);
    CBORObject deviceKey = extractDeviceKey(mso);
    if (deviceKey == null) {
      return null;
    }
    return deviceKey.EncodeToBytes();
  }

  /**
   * Extracts the DID-native issuer kid (COSE header label 4) from the IssuerAuth COSE_Sign1.
   * Checks the unprotected header first, then the protected header (mirrors x5chain extraction).
   * The kid is not covered by the COSE_Sign1 signature when carried in the unprotected header.
   *
   * @param mdocBase64 Base64URL or Base64 encoded mDoc DeviceResponse
   * @return the kid string (e.g. {@code did:omn:issuer?versionId=1#assert}), or null if absent/unparseable
   */
  public static String extractIssuerKid(String mdocBase64) {
    if (mdocBase64 == null || mdocBase64.trim().isEmpty()) {
      return null;
    }
    try {
      CBORObject issuerAuth = extractIssuerAuth(mdocBase64);
      if (issuerAuth == null || issuerAuth.size() < 2) {
        return null;
      }
      // 1) unprotected header (index 1)
      String kid = readKid(issuerAuth.get(1));
      if (kid != null) {
        return kid;
      }
      // 2) protected header (index 0, bstr-wrapped CBOR map) — robustness
      CBORObject protectedBstr = issuerAuth.get(0);
      if (protectedBstr != null) {
        try {
          return readKid(CBORObject.DecodeFromBytes(protectedBstr.GetByteString()));
        } catch (Exception ignored) {
          // fallthrough
        }
      }
      return null;
    } catch (Exception e) {
      return null;
    }
  }

  private static String readKid(CBORObject header) {
    if (header == null || header.getType() != CBORType.Map) {
      return null;
    }
    CBORObject kid = header.get(CBORObject.FromObject(4)); // COSE label 4 = kid
    if (kid == null) {
      return null;
    }
    String value;
    if (kid.getType() == CBORType.TextString) {
      value = kid.AsString();
    } else if (kid.getType() == CBORType.ByteString) {
      value = new String(kid.GetByteString(), StandardCharsets.UTF_8);
    } else {
      return null;
    }
    return value.isBlank() ? null : value;
  }

  private static List<byte[]> parseX5Chain(CBORObject x5chainObj) {
    List<byte[]> certs = new ArrayList<>();

    if (x5chainObj.getType() == CBORType.ByteString) {
      certs.add(x5chainObj.GetByteString());
    } else if (x5chainObj.getType() == CBORType.Array) {
      for (int i = 0; i < x5chainObj.size(); i++) {
        certs.add(x5chainObj.get(i).GetByteString());
      }
    }

    return certs;
  }
}
