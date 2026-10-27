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

import org.bouncycastle.asn1.ASN1Integer;
import org.omnione.did.mdoc.util.KeyUtil;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;
import java.util.logging.Logger;

final class SignatureFormatUtil {

  private static final Logger log = Logger.getLogger(SignatureFormatUtil.class.getName());

  private SignatureFormatUtil() {
  }

  static byte[] refine(byte[] signature, byte[] tbsHash, byte[] certBytes) throws Exception {
    OID4VCIssuer.validateNotNull(certBytes, "Issuer certificate");
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(
        certBytes));
    return refine(signature, tbsHash, (ECPublicKey) cert.getPublicKey());
  }

  static byte[] refine(byte[] signature, byte[] tbsHash, String publicKey) throws Exception {
    OID4VCIssuer.validateNotNull(publicKey, "DID public key");
    return refine(signature, tbsHash, toEcPublicKey(publicKey));
  }

  private static byte[] refine(byte[] signature, byte[] tbsHash, ECPublicKey publicKey)
      throws Exception {
    OID4VCIssuer.validateNotNull(signature, "Signature");
    OID4VCIssuer.validateNotNull(tbsHash, "TBS hash");
    OID4VCIssuer.validateNotNull(publicKey, "DID public key");

    if (signature.length == 64) {
      if (manualVerifyRaw(tbsHash, signature, publicKey)) {
        return signature;
      }
      byte[] swapped = swapRS(signature);
      if (manualVerifyRaw(tbsHash, swapped, publicKey)) {
        log.fine("Swapped R/S order to match verification");
        return swapped;
      }
      return signature;
    }

    if (signature.length == 65) {
      byte[] withoutTrailingRecovery = new byte[64];
      System.arraycopy(signature, 0, withoutTrailingRecovery, 0, 64);
      byte[] withoutLeadingRecovery = new byte[64];
      System.arraycopy(signature, 1, withoutLeadingRecovery, 0, 64);

      if (manualVerifyRaw(tbsHash, withoutTrailingRecovery, publicKey)) {
        return withoutTrailingRecovery;
      }
      byte[] swappedTrailing = swapRS(withoutTrailingRecovery);
      if (manualVerifyRaw(tbsHash, swappedTrailing, publicKey)) {
        return swappedTrailing;
      }
      if (manualVerifyRaw(tbsHash, withoutLeadingRecovery, publicKey)) {
        return withoutLeadingRecovery;
      }
      byte[] swappedLeading = swapRS(withoutLeadingRecovery);
      if (manualVerifyRaw(tbsHash, swappedLeading, publicKey)) {
        return swappedLeading;
      }

      log.warning("65-byte signature failed all permutations. Defaulting to first 64 bytes [R|S].");
      return withoutTrailingRecovery;
    }

    if (signature.length > 65) {
      if (signature[0] == 0x30) {
        return derToRaw(signature);
      }
      try {
        String sigStr = new String(signature, StandardCharsets.US_ASCII).trim();
        byte[] decoded = (sigStr.contains("-") || sigStr.contains("_"))
            ? Base64.getUrlDecoder().decode(sigStr)
            : Base64.getDecoder().decode(sigStr);
        return refine(decoded, tbsHash, publicKey);
      } catch (Exception ignored) {
      }
    }
    return signature;
  }

  private static ECPublicKey toEcPublicKey(String publicKey) {
    byte[] publicKeyBytes = decodePublicKey(publicKey);
    PublicKey key = isEcPoint(publicKeyBytes)
        ? KeyUtil.getPublicKeyObject(KeyUtil.unCompressPublicKey(publicKeyBytes))
        : KeyUtil.getPublicKeyObject(publicKeyBytes);

    if (!(key instanceof ECPublicKey ecPublicKey)) {
      throw new IllegalArgumentException("DID public key must be an EC public key");
    }
    return ecPublicKey;
  }

  private static byte[] decodePublicKey(String publicKey) {
    String encoded = publicKey.trim();
    try {
      if (encoded.contains("-") || encoded.contains("_")) {
        return Base64.getUrlDecoder().decode(encoded);
      }
      return Base64.getDecoder().decode(encoded);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("DID public key must be Base64/Base64URL encoded", e);
    }
  }

  private static boolean isEcPoint(byte[] publicKeyBytes) {
    return publicKeyBytes.length > 0
        && (publicKeyBytes[0] == 0x02 || publicKeyBytes[0] == 0x03
        || publicKeyBytes[0] == 0x04);
  }

  private static boolean manualVerifyRaw(byte[] hash, byte[] rawSig, ECPublicKey pubKey) {
    try {
      if (rawSig.length != 64) {
        return false;
      }
      byte[] r = new byte[32];
      System.arraycopy(rawSig, 0, r, 0, 32);
      byte[] s = new byte[32];
      System.arraycopy(rawSig, 32, s, 0, 32);
      byte[] der = new org.bouncycastle.asn1.DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{
          new ASN1Integer(new java.math.BigInteger(1, r)),
          new ASN1Integer(new java.math.BigInteger(1, s))
      }).getEncoded();

      Signature sig = Signature.getInstance("NONEwithECDSA", "BC");
      sig.initVerify(pubKey);
      sig.update(hash);
      return sig.verify(der);
    } catch (Exception e) {
      return false;
    }
  }

  private static byte[] derToRaw(byte[] der) throws Exception {
    org.bouncycastle.asn1.ASN1Sequence seq = org.bouncycastle.asn1.ASN1Sequence.getInstance(der);
    org.bouncycastle.asn1.ASN1Integer r = (org.bouncycastle.asn1.ASN1Integer) seq.getObjectAt(0);
    org.bouncycastle.asn1.ASN1Integer s = (org.bouncycastle.asn1.ASN1Integer) seq.getObjectAt(1);

    byte[] raw = new byte[64];
    copyUnsigned(r.getValue().toByteArray(), raw, 0);
    copyUnsigned(s.getValue().toByteArray(), raw, 32);
    return raw;
  }

  private static void copyUnsigned(byte[] source, byte[] target, int offset) {
    int length = source.length;
    if (length > 32) {
      System.arraycopy(source, length - 32, target, offset, 32);
    } else {
      System.arraycopy(source, 0, target, offset + 32 - length, length);
    }
  }

  private static byte[] swapRS(byte[] signature) {
    byte[] swapped = new byte[64];
    System.arraycopy(signature, 0, swapped, 32, 32);
    System.arraycopy(signature, 32, swapped, 0, 32);
    return swapped;
  }
}
