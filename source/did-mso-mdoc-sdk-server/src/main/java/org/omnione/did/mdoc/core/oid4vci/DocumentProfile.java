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

import org.omnione.did.mdoc.constant.MdocConstants;

record DocumentProfile(String docType, String namespace) {

  static DocumentProfile fromCredentialType(String credentialType) {
    OID4VCIssuer.validateNotEmpty(credentialType, "Credential type");

    if (MdocConstants.DocType.EUDI_PID_1.equals(credentialType)) {
      return new DocumentProfile(MdocConstants.DocType.EUDI_PID_1,
          MdocConstants.Namespace.EUDI_PID_1);
    }
    if (MdocConstants.DocType.ISO_18013_5_1_MDL.equals(credentialType)) {
      return new DocumentProfile(MdocConstants.DocType.ISO_18013_5_1_MDL,
          MdocConstants.Namespace.ISO_18013_5_1);
    }

    // Custom mdoc profiles conventionally use the configured doctype as their namespace.
    // Keep the explicit mappings above for standard profiles whose namespace differs.
    return new DocumentProfile(credentialType, credentialType);
  }
}
