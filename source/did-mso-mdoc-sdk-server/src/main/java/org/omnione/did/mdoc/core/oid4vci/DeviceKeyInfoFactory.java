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

import COSE.OneKey;
import com.upokecenter.cbor.CBORObject;
import org.omnione.did.mdoc.constant.MdocConstants;
import org.omnione.did.mdoc.exception.MdocException;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;
import java.util.Map;

final class DeviceKeyInfoFactory {

  private DeviceKeyInfoFactory() {
  }

  static CBORObject fromPublicKey(PublicKey publicKey) throws Exception {
    OID4VCIssuer.validateNotNull(publicKey, "Holder public key");
    if (!(publicKey instanceof ECPublicKey ecPublicKey)) {
      throw new MdocException("Holder public key must be an EC public key");
    }

    CBORObject info = CBORObject.NewMap();
    info.Add(MdocConstants.DeviceKeyInfo.DEVICE_KEY, new OneKey(ecPublicKey, null).AsCBOR());
    return info;
  }

  static CBORObject fromJwk(Map<String, Object> jwk) {
    validateJwk(jwk);

    CBORObject deviceKey = CBORObject.NewMap();
    deviceKey.Add(1, 2);
    deviceKey.Add(-1, coseCurveId(jwk.getOrDefault("crv", "P-256").toString()));
    deviceKey.Add(-2, decodeBase64Url(jwk.get("x").toString(), "Holder JWK x"));
    deviceKey.Add(-3, decodeBase64Url(jwk.get("y").toString(), "Holder JWK y"));

    CBORObject info = CBORObject.NewMap();
    info.Add(MdocConstants.DeviceKeyInfo.DEVICE_KEY, deviceKey);
    return info;
  }

  private static void validateJwk(Map<String, Object> jwk) {
    OID4VCIssuer.validateNotNull(jwk, "Holder JWK");
    if (jwk.isEmpty()) {
      throw new MdocException("Holder JWK cannot be empty");
    }
    if (!"EC".equals(jwk.get("kty"))) {
      throw new MdocException("Holder JWK kty must be 'EC'");
    }
    OID4VCIssuer.validateNotNull(jwk.get("x"), "Holder JWK x");
    OID4VCIssuer.validateNotNull(jwk.get("y"), "Holder JWK y");
  }

  private static int coseCurveId(String crv) {
    return switch (crv) {
      case "P-256" -> 1;
      case "P-384" -> 2;
      case "P-521" -> 3;
      default -> throw new MdocException("Unsupported Holder JWK curve: " + crv);
    };
  }

  private static byte[] decodeBase64Url(String value, String fieldName) {
    try {
      return Base64.getUrlDecoder().decode(value);
    } catch (IllegalArgumentException e) {
      throw new MdocException(fieldName + " must be Base64URL encoded", e);
    }
  }
}
