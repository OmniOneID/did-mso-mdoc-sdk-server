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

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.omnione.did.mdoc.constant.MdocConstants;
import org.omnione.did.mdoc.core.oid4vci.OID4VCIssuer;
import org.omnione.did.mdoc.core.oid4vp.MDocVerifier.MDocClaimsSet;

class MDocTest {

  @Test
  void mdocFullFlow() throws Exception {
    Security.addProvider(new BouncyCastleProvider());

    // Key generation (pure Java + BouncyCastle, no wallet SDK)
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));

    KeyPair issuerKeyPair = kpg.generateKeyPair();
    KeyPair holderKeyPair = kpg.generateKeyPair();
    KeyPair caKeyPair = kpg.generateKeyPair();

    // X.509 certificates
    X509Certificate caCert = generateCert(caKeyPair.getPublic(), caKeyPair, "CN=TestCA", "CN=TestCA");
    X509Certificate issuerCert = generateCert(issuerKeyPair.getPublic(), caKeyPair, "CN=TestCA", "CN=TestIssuer");
    String issuerCertBase64 = Base64.getEncoder().encodeToString(issuerCert.getEncoded());

    // 1. Issue mDoc credential (OID4VCIssuer with PrivateKey)
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("family_name", "Kim");
    claims.put("given_name", "Raon");
    claims.put("birth_date", "1990-01-15");
    claims.put("age_over_18", true);
    claims.put("issuing_country", "KR");

    OID4VCIssuer issuer = new OID4VCIssuer(issuerKeyPair.getPrivate(), "did:omn:issuer", List.of(issuerCertBase64));

    String issuerSignedBase64 = issuer.issueCredential(
        MdocConstants.DocType.EUDI_PID_1, claims, holderKeyPair.getPublic(), true);
    System.out.println("=== [1. Issue mDoc (issuerSigned)] ===");
    System.out.println(issuerSignedBase64);

    // 2. Create VP Token (all claims + DeviceAuth) - auto-detect docType
    String clientId = "decentralized_identifier:did:omn:verifier";
    String nonce = "test-nonce-12345";
    String responseUri = "https://omnione.org/verifier/response";

    String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64,
        holderKeyPair.getPrivate(), clientId, nonce, responseUri);
    System.out.println("=== [2. Create VP Token (all claims)] ===");
    System.out.println(vpToken);

    // 3. Verify VP Token (all claims)
    MDocClaimsSet result = MDocVerifier.verifyWithX5c(vpToken, List.of(caCert));
    System.out.println("=== [3. Verify VP Token (all claims)] ===");
    System.out.println(result);

    // 4. Create VP Token (selective disclosure: family_name, age_over_18 only) - auto-detect docType
    String vpTokenSelective = OID4VPHandler.createVPToken(issuerSignedBase64,
        Map.of(MdocConstants.Namespace.EUDI_PID_1, Set.of("family_name", "age_over_18")), holderKeyPair.getPrivate(), clientId, nonce, responseUri);
    System.out.println("=== [4. Create VP Token (selective disclosure)] ===");
    System.out.println(vpTokenSelective);

    // 5. Verify VP Token (selective disclosure)
    MDocClaimsSet selectiveResult = MDocVerifier.verifyWithX5c(vpTokenSelective, List.of(caCert));
    System.out.println("=== [5. Verify VP Token (selective disclosure)] ===");
    System.out.println(selectiveResult);
  }

  private static X509Certificate generateCert(java.security.PublicKey subjectPublicKey,
      KeyPair signerKeyPair, String issuerDn, String subjectDn) throws Exception {
    Instant now = Instant.now();
    JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
        new X500Name(issuerDn), BigInteger.valueOf(now.toEpochMilli()),
        Date.from(now), Date.from(now.plus(365, ChronoUnit.DAYS)),
        new X500Name(subjectDn), subjectPublicKey);
    ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withECDSA")
        .setProvider("BC").build(signerKeyPair.getPrivate());
    X509CertificateHolder certHolder = certBuilder.build(contentSigner);
    return new JcaX509CertificateConverter().setProvider("BC").getCertificate(certHolder);
  }
}
