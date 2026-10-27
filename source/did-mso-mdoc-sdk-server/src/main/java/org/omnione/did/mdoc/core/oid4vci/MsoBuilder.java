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

import com.upokecenter.cbor.CBORObject;
import org.omnione.did.mdoc.constant.MdocConstants;
import org.omnione.did.mdoc.datamodel.IssuerSignedDocument;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class MsoBuilder {

  private static final int ISSUER_SIGNED_ITEM_TAG = 24;
  private static final int FULL_DATE_TAG = 1004;
  private static final int DATE_TIME_TAG = 0;
  private static final long DEFAULT_VALIDITY_SECONDS = 3600L * 24 * 365;

  private final SecureRandom random = new SecureRandom();

  IssuerSignedDocument prepare(DocumentProfile profile, Map<String, Object> claims,
                               CBORObject deviceKeyInfo) throws Exception {
    return prepare(profile, claims, deviceKeyInfo, Map.of());
  }

  IssuerSignedDocument prepare(DocumentProfile profile, Map<String, Object> claims,
                               CBORObject deviceKeyInfo,
                               Map<String, Object> msoExtensions) throws Exception {
    OID4VCIssuer.validateNotNull(claims, "Subject claims");
    OID4VCIssuer.validateNotNull(deviceKeyInfo, "Device key info");
    OID4VCIssuer.validateNotNull(msoExtensions, "MSO extensions");

    MessageDigest sha256 = MessageDigest.getInstance(MdocConstants.Mso.SHA_256);
    List<CBORObject> issuerSignedItems = new ArrayList<>();
    Map<Integer, byte[]> digestMap = new HashMap<>();

    int digestId = 0;
    for (Map.Entry<String, Object> entry : claims.entrySet()) {
      CBORObject itemByteString = buildIssuerSignedItem(digestId, entry);
      digestMap.put(digestId, sha256.digest(itemByteString.EncodeToBytes()));
      issuerSignedItems.add(itemByteString);
      digestId++;
    }

    byte[] taggedMsoBytes = CBORObject.FromObject(
        buildMso(profile, digestMap, deviceKeyInfo, msoExtensions).EncodeToBytes())
        .WithTag(ISSUER_SIGNED_ITEM_TAG)
        .EncodeToBytes();
    return new IssuerSignedDocument(taggedMsoBytes, issuerSignedItems);
  }

  String finalizeIssuerSigned(String namespace, List<CBORObject> issuerSignedItems,
                              CBORObject issuerAuthObj) {
    CBORObject issuerSigned = CBORObject.NewMap();
    CBORObject nameSpacesMap = CBORObject.NewMap();
    nameSpacesMap.Add(namespace, CBORObject.FromObject(issuerSignedItems));
    issuerSigned.Add(MdocConstants.IssuerSigned.ISSUER_AUTH, issuerAuthObj);
    issuerSigned.Add(MdocConstants.IssuerSigned.NAME_SPACES, nameSpacesMap);

    return Base64.getUrlEncoder().withoutPadding().encodeToString(issuerSigned.EncodeToBytes());
  }

  private CBORObject buildIssuerSignedItem(int digestId, Map.Entry<String, Object> entry) {
    byte[] salt = new byte[16];
    random.nextBytes(salt);

    CBORObject item = CBORObject.NewMap();
    item.Add(MdocConstants.IssuerSignedItem.DIGEST_ID, digestId);
    item.Add(MdocConstants.IssuerSignedItem.RANDOM, salt);
    item.Add(MdocConstants.IssuerSignedItem.ELEMENT_IDENTIFIER, entry.getKey());
    item.Add(MdocConstants.IssuerSignedItem.ELEMENT_VALUE,
        prepareMdocValue(entry.getKey(), entry.getValue()));

    return CBORObject.FromObject(item.EncodeToBytes()).WithTag(ISSUER_SIGNED_ITEM_TAG);
  }

  private CBORObject buildMso(DocumentProfile profile, Map<Integer, byte[]> digestMap,
                              CBORObject deviceKeyInfo, Map<String, Object> msoExtensions) {
    CBORObject mso = CBORObject.NewMap();
    mso.Add(MdocConstants.Mso.VERSION, MdocConstants.Mso.VERSION_1_0);
    mso.Add(MdocConstants.Mso.DIGEST_ALGORITHM, MdocConstants.Mso.SHA_256);
    mso.Add(MdocConstants.Mso.DOC_TYPE, profile.docType());

    CBORObject digests = CBORObject.NewMap();
    digestMap.forEach(digests::Add);

    CBORObject nsDigests = CBORObject.NewMap();
    nsDigests.Add(profile.namespace(), digests);
    mso.Add(MdocConstants.Mso.VALUE_DIGESTS, nsDigests);
    mso.Add(MdocConstants.Mso.DEVICE_KEY_INFO, deviceKeyInfo);
    mso.Add(MdocConstants.Mso.VALIDITY_INFO, buildValidityInfo());
    for (Map.Entry<String, Object> extension : msoExtensions.entrySet()) {
      String name = extension.getKey();
      if (name == null || name.trim().isEmpty()) {
        throw new org.omnione.did.mdoc.exception.MdocException(
            "MSO extension name cannot be null or empty");
      }
      if (mso.ContainsKey(name)) {
        throw new org.omnione.did.mdoc.exception.MdocException(
            "MSO extension cannot replace reserved field: " + name);
      }
      mso.Add(name, prepareMdocValue(name, extension.getValue()));
    }
    return mso;
  }

  private CBORObject buildValidityInfo() {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    Date signed = Date.from(now);

    CBORObject validityInfo = CBORObject.NewMap();
    validityInfo.Add(MdocConstants.ValidityInfo.SIGNED, CBORObject.FromObject(signed));
    validityInfo.Add(MdocConstants.ValidityInfo.VALID_FROM, CBORObject.FromObject(signed));
    validityInfo.Add(MdocConstants.ValidityInfo.VALID_UNTIL,
        CBORObject.FromObject(Date.from(now.plusSeconds(DEFAULT_VALIDITY_SECONDS))));
    return validityInfo;
  }

  private CBORObject prepareMdocValue(String key, Object value) {
    if (value instanceof Map<?, ?> mapValue) {
      CBORObject map = CBORObject.NewMap();
      for (Map.Entry<?, ?> entry : mapValue.entrySet()) {
        map.Add(entry.getKey().toString(), prepareMdocValue(entry.getKey().toString(),
            entry.getValue()));
      }
      return map;
    }
    if (value instanceof List<?> listValue) {
      CBORObject list = CBORObject.NewArray();
      for (Object item : listValue) {
        list.Add(prepareMdocValue(null, item));
      }
      return list;
    }

    CBORObject cborValue = CBORObject.FromObject(value);
    if ("birth_date".equals(key) || "expiry_date".equals(key)) {
      return cborValue.WithTag(FULL_DATE_TAG);
    }
    if ("issue_date".equals(key)) {
      return cborValue.WithTag(DATE_TIME_TAG);
    }
    return cborValue;
  }
}
