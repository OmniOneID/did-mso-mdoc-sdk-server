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
import org.junit.jupiter.api.Test;
import org.omnione.did.mdoc.constant.MdocConstants;
import org.omnione.did.mdoc.datamodel.IssuerSignedDocument;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MsoBuilderTest {

  @Test
  void validityInfoUsesTdateWithoutFractionalSeconds() throws Exception {
    IssuerSignedDocument document = prepare(Map.of());
    CBORObject taggedMso = CBORObject.DecodeFromBytes(document.getTaggedMsoBytes());
    CBORObject mso = CBORObject.DecodeFromBytes(taggedMso.GetByteString());
    CBORObject validityInfo = mso.get(MdocConstants.Mso.VALIDITY_INFO);

    for (String field : new String[]{MdocConstants.ValidityInfo.SIGNED,
        MdocConstants.ValidityInfo.VALID_FROM, MdocConstants.ValidityInfo.VALID_UNTIL}) {
      CBORObject value = validityInfo.get(field);
      assertTrue(value.isTagged());
      assertEquals(0, value.getMostInnerTag().ToInt32Checked());
      assertTrue(value.AsString().matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z"));
      assertFalse(value.AsString().contains("."));
    }
  }

  @Test
  void expiryDateUsesFullDateTag() throws Exception {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("birth_date", "1990-05-15");
    claims.put("expiry_date", "2036-01-10");

    IssuerSignedDocument document = prepare(claims);
    for (CBORObject wrappedItem : document.getIssuerSignedItems()) {
      CBORObject item = CBORObject.DecodeFromBytes(wrappedItem.GetByteString());
      String identifier = item.get(MdocConstants.IssuerSignedItem.ELEMENT_IDENTIFIER).AsString();
      CBORObject value = item.get(MdocConstants.IssuerSignedItem.ELEMENT_VALUE);

      assertTrue(value.isTagged());
      assertEquals(1004, value.getMostInnerTag().ToInt32Checked(), identifier);
    }
  }

  private IssuerSignedDocument prepare(Map<String, Object> claims) throws Exception {
    DocumentProfile profile = DocumentProfile.fromCredentialType(MdocConstants.DocType.EUDI_PID_1);
    return new MsoBuilder().prepare(profile, claims, CBORObject.NewMap());
  }
}
