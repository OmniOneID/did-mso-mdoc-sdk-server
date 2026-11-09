---
puppeteer:
    pdf:
        format: A4
        displayHeaderFooter: true
        landscape: false
        scale: 0.8
        margin:
            top: 1.2cm
            right: 1cm
            bottom: 1cm
            left: 1cm
    image:
        quality: 100
        fullPage: false
---

# MSO MDOC SDK Server API

| Item           | Content                    |
| -------------- | -------------------------- |
| Subject        | MSO MDOC SDK Server API    |
| Author         | OpenSource R&D Team          |
| Date           | 2026-11-09                 |
| Version        | v3.0.0                     |

| Version | Date       | Changes                  |
| ------- | ---------- | ------------------------ |
| v3.0.0  | 2026-03-03 | Initial version          |
| v3.0.0  | 2026-06-19 | Added DID-based IssuerAuth APIs and synchronized parser visibility |
| v3.0.0  | 2026-10-27 | Added DID-native verification APIs and JWK thumbprint binding for encrypted responses |
| v3.0.0  | 2026-11-09 | Documented all public APIs and corrected signatures |

<div style="page-break-after: always;"></div>

# Table of Contents

- [1. OID4VCI API List](#1-oid4vci-api-list)
  - [1.1. OID4VCIssuer Constructor (PrivateKey, String)](#11-oid4vcissuer-constructor-privatekey-string)
  - [1.2. OID4VCIssuer Constructor (PrivateKey, String, List)](#12-oid4vcissuer-constructor-privatekey-string-list)
  - [1.3. OID4VCIssuer Constructor (CompactSigner, String, String)](#13-oid4vcissuer-constructor-compactsigner-string-string)
  - [1.4. OID4VCIssuer Constructor (CompactSigner, String, String, String, List)](#14-oid4vcissuer-constructor-compactsigner-string-string-string-list)
  - [1.5. issueCredential (with PublicKey)](#15-issuecredential-with-publickey)
  - [1.6. issueCredential (with PublicKey, PrivateKey)](#16-issuecredential-with-publickey-privatekey)
  - [1.7. issueCredential (with JWK)](#17-issuecredential-with-jwk)
  - [1.8. issueCredential (with JWK, PrivateKey)](#18-issuecredential-with-jwk-privatekey)
  - [1.9. issueCredential (with PublicKey, DID public key)](#19-issuecredential-with-publickey-did-public-key)
  - [1.10. issueCredential (with JWK, DID public key)](#110-issuecredential-with-jwk-did-public-key)
  - [1.11. DID signature refinement](#111-did-signature-refinement)
  - [1.12. Low-level generateMdoc overloads](#112-low-level-generatemdoc-overloads)
  - [1.13. Holder X.509 issuance status](#113-holder-x509-issuance-status)
  - [1.14. Signed MSO extensions](#114-signed-mso-extensions)
  - [1.15. verifySignature (deprecated)](#115-verifysignature-deprecated)
  - [1.16. validateElement](#116-validateelement)
- [2. OID4VP API List](#2-oid4vp-api-list)
  - [2.1. createVPToken (auto-resolve docType)](#21-createvptoken-auto-resolve-doctype)
  - [2.2. createVPToken (auto-resolve docType, selective disclosure)](#22-createvptoken-auto-resolve-doctype-selective-disclosure)
  - [2.3. createVPToken (auto-resolve docType, with DeviceAuth)](#23-createvptoken-auto-resolve-doctype-with-deviceauth)
  - [2.4. createVPToken (auto-resolve docType, selective + DeviceAuth)](#24-createvptoken-auto-resolve-doctype-selective--deviceauth)
  - [2.5. createVPToken (explicit docType)](#25-createvptoken-explicit-doctype)
  - [2.6. createVPToken (explicit docType, selective disclosure)](#26-createvptoken-explicit-doctype-selective-disclosure)
  - [2.7. createVPToken (explicit docType, with DeviceAuth)](#27-createvptoken-explicit-doctype-with-deviceauth)
  - [2.8. createVPToken (explicit docType, selective + DeviceAuth)](#28-createvptoken-explicit-doctype-selective--deviceauth)
  - [2.9. createVPTokenWithDcqlId (auto-resolve docType, deprecated)](#29-createvptokenwithdcqlid-auto-resolve-doctype-deprecated)
  - [2.10. createVPTokenWithDcqlId (explicit docType, deprecated)](#210-createvptokenwithdcqlid-explicit-doctype-deprecated)
- [3. Verification API List](#3-verification-api-list)
  - [3.1. MDocVerifier Constructor ()](#31-mdocverifier-constructor-)
  - [3.2. MDocVerifier Constructor (List)](#32-mdocverifier-constructor-list)
  - [3.3. verifyWithX5c (String)](#33-verifywithx5c-string)
  - [3.4. verifyWithX5c (String, List)](#34-verifywithx5c-string-list)
  - [3.5. verifyWithX5c (String, String, String, String)](#35-verifywithx5c-string-string-string-string)
  - [3.6. verifyWithX5c (String, List, String, String, String)](#36-verifywithx5c-string-list-string-string-string)
  - [3.7. requireDeviceAuth](#37-requiredeviceauth)
  - [3.8. requireValidityInfo](#38-requirevalidityinfo)
  - [3.9. verify (String)](#39-verify-string)
  - [3.10. verify (String, String, String, String)](#310-verify-string-string-string-string)
  - [3.11. verify (String, String, String, String, byte[])](#311-verify-string-string-string-string-byte)
  - [3.12. verifyWithIssuerPublicKey (String, String)](#312-verifywithissuerpublickey-string-string)
  - [3.13. verifyDeviceAuthOnly (String, String, String, String)](#313-verifydeviceauthonly-string-string-string-string)
  - [3.14. verifyDeviceAuthOnly (String, String, String, String, byte[])](#314-verifydeviceauthonly-string-string-string-string-byte)
- [4. Parser API List](#4-parser-api-list)
  - [4.1. decodeBase64](#41-decodebase64)
  - [4.2. decodeDeviceResponse](#42-decodedeviceresponse)
  - [4.3. extractFirstDocument](#43-extractfirstdocument)
  - [4.4. extractIssuerAuth](#44-extractissuerauth)
  - [4.5. extractX5Chain](#45-extractx5chain)
  - [4.6. extractMSO](#46-extractmso)
  - [4.7. extractDeviceKey](#47-extractdevicekey)
  - [4.8. cborToJavaObject](#48-cbortojavaobject)
  - [4.9. isDeviceResponse](#49-isdeviceresponse)
  - [4.10. extractDeviceKeyBytes](#410-extractdevicekeybytes)
  - [4.11. extractIssuerKid](#411-extractissuerkid)
- [5. Filter API List](#5-filter-api-list)
  - [5.1. filterNameSpaces](#51-filternamespaces)
- [6. Interface List](#6-interface-list)
  - [6.1. CompactSigner](#61-compactsigner)
- [7. Data Models](#7-data-models)
  - [7.1. IssuerSignedDocument](#71-issuersigneddocument)
  - [7.2. DeviceSignedDocument](#72-devicesigneddocument)
  - [7.3. MDocClaimsSet](#73-mdocclaimsset)
- [8. Auxiliary Utilities](#8-auxiliary-utilities)
  - [8.1. KeyUtil](#81-keyutil)
  - [8.2. CoseSignatureUtils](#82-cosesignatureutils)

# 1. OID4VCI API List

## 1.1. OID4VCIssuer Constructor (PrivateKey, String)

### Class Name
`OID4VCIssuer`

### Function Name
`OID4VCIssuer`

### Function Description
`Creates an OID4VCIssuer instance with a direct private key and DID-based KID. Use it with the PrivateKey issuance methods (1.6, 1.8). The KID is only validated: IssuerAuth produced by this instance carries neither x5chain nor kid, so the verifier must obtain the issuer public key by other means (see 3.12).`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerPrivateKey | PrivateKey | The issuer's private key for COSE signing | **M** | Must not be null |
| issuerKid | String | DID-based key identifier (e.g., "did:omn:issuer#key-1") | **M** | Must not be null or empty |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| OID4VCIssuer | A new OID4VCIssuer instance configured with direct private key | **M** | - |

### Function Declaration
```java
public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuerKid)
```

### Function Usage
```java
PrivateKey issuerPrivateKey = // load issuer EC private key
String issuerKid = "did:omn:issuer?version=1#assert";

OID4VCIssuer issuer = new OID4VCIssuer(issuerPrivateKey, issuerKid);
```

## 1.2. OID4VCIssuer Constructor (PrivateKey, String, List)

### Class Name
`OID4VCIssuer`

### Function Name
`OID4VCIssuer`

### Function Description
`Creates an OID4VCIssuer instance with a direct private key and X.509 certificate chain. The certificate chain is embedded in the COSE_Sign1 unprotected header as x5chain (label 33). Use it with the PrivateKey issuance methods (1.6, 1.8). The issuer value is validated but not written into the credential.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerPrivateKey | PrivateKey | The issuer's private key for COSE signing | **M** | Must not be null |
| issuer | String | The issuer identifier | **M** | Must not be null or empty |
| issuerX5cChain | List&lt;String&gt; | Base64-encoded X.509 certificate chain | **M** | Must not be null or empty |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| OID4VCIssuer | A new OID4VCIssuer instance configured with X.509 chain | **M** | - |

### Function Declaration
```java
public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuer, List<String> issuerX5cChain)
```

### Function Usage
```java
PrivateKey issuerPrivateKey = // load issuer EC private key
String issuer = "did:omn:issuer";
List<String> x5cChain = List.of(leafCertBase64, intermediateCertBase64, rootCertBase64);

OID4VCIssuer oid4vcIssuer = new OID4VCIssuer(issuerPrivateKey, issuer, x5cChain);
```

## 1.3. OID4VCIssuer Constructor (CompactSigner, String, String)

### Class Name
`OID4VCIssuer`

### Function Name
`OID4VCIssuer`

### Function Description
`Creates an OID4VCIssuer instance with a wallet-based CompactSigner and DID-based KID. The CompactSigner delegates signing to an external wallet or HSM. The key ID fragment is extracted from the issuerKid after the '#' separator and passed to the CompactSigner; issuerKid itself is written to the COSE kid header. Use it with the DID-based issuance methods (1.9, 1.10). The X.509-based methods (1.5, 1.7) fail with this instance because it has no certificate chain.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| compactSigner | CompactSigner | Functional interface for wallet/HSM-based signing | **M** | Must not be null |
| issuerKid | String | DID-based key identifier (e.g., "did:omn:issuer#key-1") | **M** | Must contain a non-empty '#' fragment |
| keyAlgorithm | String | The key algorithm identifier (e.g., "ES256") | **M** | Must not be null or empty; IssuerAuth always uses ES256 (COSE alg -7) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| OID4VCIssuer | A new OID4VCIssuer instance configured with CompactSigner | **M** | - |

### Function Declaration
```java
public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm)
```

### Function Usage
```java
CompactSigner walletSigner = (keyId, hash) -> walletService.sign(keyId, hash);
String issuerKid = "did:omn:issuer?version=1#assert";
String keyAlgorithm = "ES256";

OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, keyAlgorithm);
```

## 1.4. OID4VCIssuer Constructor (CompactSigner, String, String, String, List)

### Class Name
`OID4VCIssuer`

### Function Name
`OID4VCIssuer`

### Function Description
`Creates an OID4VCIssuer instance with a wallet-based CompactSigner combined with X.509 certificate chain. This constructor supports both wallet/HSM signing delegation and X.509 PKI-based trust validation. The chain is written to the x5chain header and its leaf certificate is used to normalize the signer output. Use it with the X.509-based issuance methods (1.5, 1.7).`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| compactSigner | CompactSigner | Functional interface for wallet/HSM-based signing | **M** | Must not be null |
| issuerKid | String | DID-based key identifier (e.g., "did:omn:issuer#key-1") | **M** | Must contain a non-empty '#' fragment, which is passed to the CompactSigner as keyId |
| keyAlgorithm | String | The key algorithm identifier (e.g., "ES256") | **M** | Must not be null or empty; IssuerAuth always uses ES256 (COSE alg -7) |
| issuer | String | The issuer identifier | **M** | Must not be null or empty; not written into the credential |
| issuerX5cChain | List&lt;String&gt; | Base64-encoded X.509 certificate chain | **M** | Must not be null or empty |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| OID4VCIssuer | A new OID4VCIssuer instance configured with CompactSigner and X.509 chain | **M** | - |

### Function Declaration
```java
public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm, String issuer, List<String> issuerX5cChain)
```

### Function Usage
```java
CompactSigner walletSigner = (keyId, hash) -> walletService.sign(keyId, hash);
String issuerKid = "did:omn:issuer?version=1#assert";
String keyAlgorithm = "ES256";
String issuer = "did:omn:issuer";
List<String> x5cChain = List.of(leafCertBase64, intermediateCertBase64, rootCertBase64);

OID4VCIssuer oid4vcIssuer = new OID4VCIssuer(walletSigner, issuerKid, keyAlgorithm, issuer, x5cChain);
```

## 1.5. issueCredential (with PublicKey)

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Issues an mDoc credential using the CompactSigner and the issuer X.509 chain. The instance must be created with the CompactSigner and X.509 constructor (1.4); other instances throw MdocException. The holder's EC public key is embedded in the MSO deviceKeyInfo. The credentialType determines the docType and namespace: "eu.europa.ec.eudi.pid.1" and "org.iso.18013.5.1.mDL" use the namespaces "eu.europa.ec.eudi.pid.1" and "org.iso.18013.5.1", and any other value is used as both docType and namespace. birth_date and expiry_date are tagged as full-date (tag 1004) and issue_date as tdate (tag 0). The MSO is valid for 365 days. Returns a Base64URL-encoded IssuerSigned CBOR structure. The overload with msoExtensions adds signed MSO fields (see 1.14).`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderPublicKey | PublicKey | The holder's EC public key | **M** | Must be an ECPublicKey |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overload that declares it; must not be null (see 1.14) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, "ES256", "did:omn:issuer", x5cChain);

Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "DOE");
claims.put("given_name", "JOHN");
claims.put("birth_date", "1990-01-15");

PublicKey holderPublicKey = // load holder EC public key

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderPublicKey);
```

## 1.6. issueCredential (with PublicKey, PrivateKey)

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Issues an mDoc credential using the direct PrivateKey (not CompactSigner). The instance must be created with a PrivateKey constructor (1.1 or 1.2). The boolean parameter only selects this overload; its value is ignored. x5chain is written only when the instance has a certificate chain (1.2). The holder's EC public key is embedded in the MSO deviceKeyInfo. Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderPublicKey | PublicKey | The holder's EC public key | **M** | Must be an ECPublicKey |
| isPrivateKey | boolean | Flag to select PrivateKey signing path | **M** | Value is ignored |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overload that declares it; must not be null (see 1.14) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, boolean isPrivateKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, boolean isPrivateKey, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(issuerPrivateKey, "did:omn:issuer", x5cChain);

Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "DOE");
claims.put("given_name", "JOHN");

PublicKey holderPublicKey = // load holder EC public key

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderPublicKey, true);
```

## 1.7. issueCredential (with JWK)

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Issues an mDoc credential using the CompactSigner and the issuer X.509 chain, with the holder's key provided as a JWK map. The instance must be created with the CompactSigner and X.509 constructor (1.4). The JWK must have "kty" = "EC" and Base64URL "x" and "y"; "crv" may be P-256 (default), P-384 or P-521. The JWK is converted to a COSE deviceKey and embedded in the MSO deviceKeyInfo. Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderJwk | Map&lt;String, Object&gt; | The holder's public key in JWK format | **M** | "kty" must be "EC"; "x" and "y" are required |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overload that declares it; must not be null (see 1.14) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, "ES256", "did:omn:issuer", x5cChain);

Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "DOE");
claims.put("given_name", "JOHN");

Map<String, Object> holderJwk = new LinkedHashMap<>();
holderJwk.put("kty", "EC");
holderJwk.put("crv", "P-256");
holderJwk.put("x", "base64url-encoded-x-coordinate");
holderJwk.put("y", "base64url-encoded-y-coordinate");

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderJwk);
```

## 1.8. issueCredential (with JWK, PrivateKey)

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Issues an mDoc credential using the direct PrivateKey (not CompactSigner) with the holder's key provided as a JWK map. The instance must be created with a PrivateKey constructor (1.1 or 1.2). The boolean parameter only selects this overload; its value is ignored. The JWK rules are the same as in 1.7. Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderJwk | Map&lt;String, Object&gt; | The holder's public key in JWK format | **M** | "kty" must be "EC"; "x" and "y" are required |
| isPrivateKey | boolean | Flag to select PrivateKey signing path | **M** | Value is ignored |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overload that declares it; must not be null (see 1.14) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, boolean isPrivateKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, boolean isPrivateKey, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(issuerPrivateKey, "did:omn:issuer", x5cChain);

Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "DOE");
claims.put("given_name", "JOHN");

Map<String, Object> holderJwk = new LinkedHashMap<>();
holderJwk.put("kty", "EC");
holderJwk.put("crv", "P-256");
holderJwk.put("x", "base64url-encoded-x-coordinate");
holderJwk.put("y", "base64url-encoded-y-coordinate");

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderJwk, true);
```

## 1.9. issueCredential (with PublicKey, DID public key)

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Issues an mDoc whose IssuerAuth uses the COSE kid header (label 4, set to the issuerKid of the instance) rather than x5chain. The instance must be created with the CompactSigner and KID constructor (1.3). didPublicKey is the issuer's DID verification-method public key and is used to normalize the signature returned by the CompactSigner (see 1.11). The holder's EC public key is embedded in the MSO deviceKeyInfo. Claims, namespace and validity are handled as in 1.5.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | Mapped to docType and namespace as in 1.5 |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderPublicKey | PublicKey | The holder's EC public key | **M** | Must be an ECPublicKey |
| didPublicKey | String | Issuer DID public key | **M** | Base64 or Base64URL; P-256 point (compressed or uncompressed) or X.509 SubjectPublicKeyInfo |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overload that declares it; must not be null (see 1.14) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, String didPublicKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, String didPublicKey, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
CompactSigner walletSigner = (keyId, hash) -> walletService.sign(keyId, hash);
OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, "did:omn:issuer?versionId=1#assert", "ES256");

String issuerDidPublicKey = // issuer public key from the DID Document
PublicKey holderPublicKey = // load holder EC public key

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderPublicKey, issuerDidPublicKey);
```

## 1.10. issueCredential (with JWK, DID public key)

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Same DID-based IssuerAuth flow as 1.9, using the holder JWK as DeviceKeyInfo input. The instance must be created with constructor 1.3. The JWK rules are the same as in 1.7.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | Mapped to docType and namespace as in 1.5 |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderJwk | Map&lt;String, Object&gt; | The holder's public key in JWK format | **M** | "kty" must be "EC"; "x" and "y" are required |
| didPublicKey | String | Issuer DID public key | **M** | Base64 or Base64URL; P-256 point (compressed or uncompressed) or X.509 SubjectPublicKeyInfo |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overload that declares it; must not be null (see 1.14) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, String didPublicKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, String didPublicKey, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, "did:omn:issuer?versionId=1#assert", "ES256");

Map<String, Object> holderJwk = new LinkedHashMap<>();
holderJwk.put("kty", "EC");
holderJwk.put("crv", "P-256");
holderJwk.put("x", "base64url-encoded-x-coordinate");
holderJwk.put("y", "base64url-encoded-y-coordinate");

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderJwk, issuerDidPublicKey);
```

## 1.11. DID signature refinement

### Class Name
`OID4VCIssuer`

### Function Name
`refineSignatureAdvanced`

### Function Description
`Static helper that converts a CompactSigner signature to IEEE P1363 raw R||S (64 bytes) by checking candidates against the issuer DID public key. A 64-byte input is returned as is, or with R and S swapped when only the swapped form verifies. A 65-byte input is tried without its trailing or leading byte (recovery ID), in both R/S orders. An input longer than 65 bytes is converted from DER when it starts with 0x30, otherwise decoded as Base64 or Base64URL text and refined again. When no candidate verifies, the 64-byte form (or the input itself) is returned without error, so the result does not prove that the signature is valid.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| sig | byte[] | Signature returned by the CompactSigner | **M** | null throws MdocException |
| tbsHash | byte[] | SHA-256 hash that was signed | **M** | null throws MdocException |
| publicKey | String | Issuer DID public key | **M** | Base64 or Base64URL; P-256 point or X.509 SubjectPublicKeyInfo. Invalid encoding throws IllegalArgumentException |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| byte[] | Signature in raw R‖S form | **M** | Returned unchanged when no rule applies |

### Function Declaration
```java
public static byte[] refineSignatureAdvanced(byte[] sig, byte[] tbsHash, String publicKey) throws Exception
```

### Function Usage
```java
byte[] signerOutput = walletSigner.sign(keyId, tbsHash);
byte[] rawSignature = OID4VCIssuer.refineSignatureAdvanced(signerOutput, tbsHash, issuerDidPublicKey);
```

## 1.12. Low-level generateMdoc overloads

### Class Name
`OID4VCIssuer`

### Function Name
`generateMdoc`

### Function Description
`Low-level issuance that takes an already encoded DeviceKeyInfo CBOR map ({"deviceKey": COSE_Key}) and explicit signing inputs instead of the instance configuration. The overload selects the signing mode: CompactSigner with List<String> issuerX5cChain writes x5chain and normalizes the signature with the leaf certificate (issuerKid is not used); CompactSigner with String didPublicKey writes issuerKid as the COSE kid header and normalizes with didPublicKey; PrivateKey signs directly and writes x5chain only when issuerX5cChain is not empty. keyId is the key ID passed to the CompactSigner. The variants with msoExtensions add signed MSO fields (see 1.14).`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| claims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| deviceKeyInfo | CBORObject | DeviceKeyInfo CBOR map containing "deviceKey" | **M** | Must not be null |
| compactSigner | CompactSigner | Wallet/HSM signer | **M** | CompactSigner overloads only |
| issuerKid | String | Issuer DID URL | **M** | Written as kid in the DID overload; ignored in the X.509 overload |
| issuerX5cChain | List&lt;String&gt; | Issuer X.509 chain, Base64 DER, leaf first | **M** | Required in the CompactSigner X.509 overload; may be null or empty in the PrivateKey overload |
| didPublicKey | String | Issuer DID public key | **M** | DID overload only |
| issuerPrivateKey | PrivateKey | Issuer EC private key | **M** | PrivateKey overload only |
| credentialType | String | The document type identifier | **M** | Mapped to docType and namespace as in 1.5 |
| keyId | String | Key ID passed to the CompactSigner | **M** | CompactSigner overloads only |
| msoExtensions | Map&lt;String, Object&gt; | Additional fields for the MSO | **O** | Only in the overloads that declare it |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain, String credentialType, String keyId) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain, String credentialType, String keyId, Map<String, Object> msoExtensions) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, String didPublicKey, String credentialType, String keyId) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, String didPublicKey, String credentialType, String keyId, Map<String, Object> msoExtensions) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, PrivateKey issuerPrivateKey, List<String> issuerX5cChain, String credentialType) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, PrivateKey issuerPrivateKey, List<String> issuerX5cChain, String credentialType, Map<String, Object> msoExtensions) throws Exception
```

### Function Usage
```java
CBORObject deviceKeyInfo = CBORObject.NewMap();
deviceKeyInfo.Add("deviceKey", holderCoseKey); // COSE_Key CBOR map of the holder key

String issuerSignedBase64 = issuer.generateMdoc(
    claims,
    deviceKeyInfo,
    walletSigner,
    "did:omn:issuer?versionId=1#assert",
    issuerDidPublicKey,
    "eu.europa.ec.eudi.pid.1",
    "assert"
);
```

## 1.13. Holder X.509 issuance status

### Class Name
`OID4VCIssuer`

### Function Name
`issueCredential`

### Function Description
`Reserved overload for Holder X.509-based DeviceKeyInfo. It is not implemented and always throws MdocException ("Holder X5C based issuance is not implemented").`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | Not used |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Not used |
| holderX5cChain | List&lt;String&gt; | Holder X.509 certificate chain | **M** | Not used |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Never returned | - | Always throws MdocException |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, List<String> holderX5cChain) throws MdocException
```

### Function Usage
```java
try {
    issuer.issueCredential("org.iso.18013.5.1.mDL", claims, holderX5cChain);
} catch (MdocException e) {
    // Holder X.509 based issuance is not supported; use a PublicKey or JWK overload
}
```

## 1.14. Signed MSO extensions

All PublicKey and JWK issuance paths provide an overload whose last parameter is
`Map<String, Object> msoExtensions`. Each entry is encoded directly into the
Mobile Security Object and is therefore covered by IssuerAuth. Existing
overloads remain compatible and use an empty extension map.

```java
Map<String, Object> statusList = Map.of(
    "idx", 42,
    "uri", "https://issuer.example.com/status-lists/1");

String credential = issuer.issueCredential(
    credentialType,
    subjectClaims,
    holderJwk,
    didPublicKey,
    Map.of("status", Map.of("status_list", statusList))
);
```

Extension names must be non-empty and cannot replace reserved MSO fields such
as `version`, `digestAlgorithm`, `valueDigests`, `deviceKeyInfo`, `docType`, or
`validityInfo`. A non-null map is required.

## 1.15. verifySignature (deprecated)

### Class Name
`OID4VCIssuer`

### Function Name
`verifySignature`

### Function Description
`Deprecated and kept only for binary compatibility. Verifies an IssuerAuth COSE_Sign1 with a fixed development public key embedded in the SDK, not with the issuer's key, so the result says nothing about the actual issuer. Returns false on a COSE error. Use the MDocVerifier APIs (chapter 3) instead.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerAuthBytes | byte[] | Encoded IssuerAuth COSE_Sign1 | **M** | - |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| boolean | true if the signature verifies with the embedded development key | **M** | false on a COSE error |

### Function Declaration
```java
@Deprecated
public boolean verifySignature(byte[] issuerAuthBytes)
```

### Function Usage
```java
// Do not use verifySignature. Verify the credential with MDocVerifier instead.
MDocVerifier.MDocClaimsSet claimsSet = MDocVerifier.verifyWithX5c(vpToken, trustedRoots);
```

## 1.16. validateElement

### Class Name
`MdlDataValidator`

### Function Name
`validateElement`

### Function Description
`Checks the type and format of one ISO/IEC 18013-5 mDL data element. OID4VCIssuer does not call it, so call it before issuance if needed. family_name, given_name, issuing_authority, document_number, administrative_number, birth_place and resident_address/city/state/postal_code must be Latin-1 strings of at most 150 characters. issuing_country, nationality and resident_country must be two upper-case letters. sex must be Integer 0, 1 or 2. eye_colour and hair_colour must be one of the ISO values. height, weight, age_in_years and age_birth_year must be a non-negative Integer (Long is rejected). age_over_NN must be Boolean. portrait, signature_usual_mark and biometric_template_face must be byte[]. birth_date must be YYYY-MM-DD; issue_date and expiry_date may be YYYY-MM-DD or YYYY-MM-DDThh:mm:ssZ; portrait_capture_date must be YYYY-MM-DDThh:mm:ssZ. family_name_national_character and given_name_national_character only need to be strings. Any other identifier returns true.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| identifier | String | Data element identifier | **M** | null throws NullPointerException |
| value | Object | Data element value | **M** | null returns false |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| boolean | true if the value is valid or the identifier is not checked | **M** | - |

### Function Declaration
```java
public static boolean validateElement(String identifier, Object value)
```

### Function Usage
```java
if (!MdlDataValidator.validateElement("birth_date", "1990-01-15")) {
    throw new IllegalArgumentException("Invalid birth_date");
}
```

# 2. OID4VP API List

## 2.1. createVPToken (auto-resolve docType)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token containing all claims without DeviceAuth. The docType is automatically resolved from the first namespace in IssuerSigned (EUDI_PID_1 → eu.europa.ec.eudi.pid.1, ISO_18013_5_1 → org.iso.18013.5.1.mDL). Only these two namespaces are recognized; for any other docType use an explicit docType overload (2.5 to 2.8), otherwise MdocException is thrown. The input must be Base64URL; standard Base64 containing '+' or '/' fails with IllegalArgumentException.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer
String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64);
```

## 2.2. createVPToken (auto-resolve docType, selective disclosure)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token with selective disclosure filtering. The docType is automatically resolved from the namespace. Only the claims specified in requestedClaims are included. An empty set means all elements in that namespace are included. Namespaces missing from requestedClaims are excluded, and a namespace with no matching element is dropped. null or an empty map includes all claims.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | Empty set includes all elements in namespace; null includes all claims |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, Map<String, Set<String>> requestedClaims) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer

Map<String, Set<String>> requestedClaims = new HashMap<>();
requestedClaims.put("eu.europa.ec.eudi.pid.1", Set.of("family_name", "given_name", "birth_date"));

String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64, requestedClaims);
```

## 2.3. createVPToken (auto-resolve docType, with DeviceAuth)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token containing all claims with DeviceAuth (COSE_Sign1 deviceSignature). The docType is automatically resolved from the namespace. The DeviceAuth binds the presentation to the OID4VP session using clientId, nonce, and responseUri to construct the SessionTranscript per Appendix B.3.4. The holder-side SessionTranscript always uses jwk_thumbprint = null, so the verifier must check it as a plaintext response (jwkThumbprint = null). The signature algorithm follows the key size (P-256 → ES256, P-384 → ES384, larger → ES512). If any of holderPrivateKey, clientId, nonce or responseUri is null, the token is created with an empty deviceAuth and no error.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **M** | Must correspond to deviceKey in MSO |
| clientId | String | The verifier's client identifier | **M** | Used in SessionTranscript |
| nonce | String | Random nonce for session binding | **M** | Used in SessionTranscript |
| responseUri | String | The verifier's response URI | **M** | Used in SessionTranscript |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer
PrivateKey holderPrivateKey = // load holder EC private key

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    holderPrivateKey,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 2.4. createVPToken (auto-resolve docType, selective + DeviceAuth)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token with both selective disclosure and DeviceAuth. The docType is automatically resolved from the namespace. This is the full-featured auto-detect VP Token creation method.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | null includes all claims |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **O** | null skips DeviceAuth |
| clientId | String | The verifier's client identifier | **O** | null omits DeviceAuth without error |
| nonce | String | Random nonce for session binding | **O** | null omits DeviceAuth without error |
| responseUri | String | The verifier's response URI | **O** | null omits DeviceAuth without error |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, Map<String, Set<String>> requestedClaims, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer
PrivateKey holderPrivateKey = // load holder EC private key

Map<String, Set<String>> requestedClaims = new HashMap<>();
requestedClaims.put("eu.europa.ec.eudi.pid.1", Set.of("family_name", "given_name"));

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    requestedClaims,
    holderPrivateKey,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 2.5. createVPToken (explicit docType)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token containing all claims without DeviceAuth. The docType is explicitly provided by the caller.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, String docType) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer
String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64, MdocConstants.DocType.EUDI_PID_1);
```

## 2.6. createVPToken (explicit docType, selective disclosure)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token with selective disclosure filtering. The docType is explicitly provided by the caller.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | Empty set includes all elements in namespace; null includes all claims |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, String docType, Map<String, Set<String>> requestedClaims) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer

Map<String, Set<String>> requestedClaims = new HashMap<>();
requestedClaims.put("eu.europa.ec.eudi.pid.1", Set.of("family_name", "given_name", "birth_date"));

String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64, MdocConstants.DocType.EUDI_PID_1, requestedClaims);
```

## 2.7. createVPToken (explicit docType, with DeviceAuth)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token containing all claims with DeviceAuth. The docType is explicitly provided by the caller. DeviceAuth is built as in 2.3; if any of holderPrivateKey, clientId, nonce or responseUri is null, the token is created with an empty deviceAuth and no error.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **M** | Must correspond to deviceKey in MSO |
| clientId | String | The verifier's client identifier | **M** | Used in SessionTranscript |
| nonce | String | Random nonce for session binding | **M** | Used in SessionTranscript |
| responseUri | String | The verifier's response URI | **M** | Used in SessionTranscript |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, String docType, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer
PrivateKey holderPrivateKey = // load holder EC private key

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    MdocConstants.DocType.EUDI_PID_1,
    holderPrivateKey,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 2.8. createVPToken (explicit docType, selective + DeviceAuth)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token with both selective disclosure and DeviceAuth. The docType is explicitly provided. This is the primary method that all other createVPToken overloads delegate to. It decodes the Base64URL IssuerSigned, keeps issuerAuth, filters nameSpaces with IssuerSignedItemFilter (5.1), and returns a DeviceResponse {version: "1.0", documents: [{docType, issuerSigned, deviceSigned}], status: 0}. deviceSigned has an empty tag-24 nameSpaces map and a deviceAuth that contains deviceSignature only when holderPrivateKey, clientId, nonce and responseUri are all non-null (SessionTranscript as in 2.3). Throws MdocException when issuerSignedBase64 or docType is empty or issuerAuth is missing.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | null includes all claims |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **O** | null skips DeviceAuth |
| clientId | String | The verifier's client identifier | **O** | null omits DeviceAuth without error |
| nonce | String | Random nonce for session binding | **O** | null omits DeviceAuth without error |
| responseUri | String | The verifier's response URI | **O** | null omits DeviceAuth without error |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded DeviceResponse CBOR | **M** | Without padding |

### Function Declaration
```java
public static String createVPToken(String issuerSignedBase64, String docType, Map<String, Set<String>> requestedClaims, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String issuerSignedBase64 = // Base64URL-encoded IssuerSigned from issuer
PrivateKey holderPrivateKey = // load holder EC private key

Map<String, Set<String>> requestedClaims = new HashMap<>();
requestedClaims.put("eu.europa.ec.eudi.pid.1", Set.of("family_name", "given_name"));

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    MdocConstants.DocType.EUDI_PID_1,
    requestedClaims,
    holderPrivateKey,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 2.9. createVPTokenWithDcqlId (auto-resolve docType, deprecated)

### Class Name
`OID4VPHandler`

### Function Name
`createVPTokenWithDcqlId`

### Function Description
`Deprecated; will be removed in a future release. Same as createVPToken in 2.4 (auto-resolved docType), but returns the VP Token wrapped in a JSON string {"<dcqlId>":["<vpToken>"]}. dcqlId is inserted without JSON escaping, so it must not contain quotes or backslashes.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | null includes all claims |
| dcqlId | String | DCQL credential query identifier | **M** | Used as the JSON key |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **O** | null skips DeviceAuth |
| clientId | String | The verifier's client identifier | **O** | null omits DeviceAuth without error |
| nonce | String | Random nonce for session binding | **O** | null omits DeviceAuth without error |
| responseUri | String | The verifier's response URI | **O** | null omits DeviceAuth without error |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | JSON string {"dcqlId":["vpToken"]} | **M** | - |

### Function Declaration
```java
@Deprecated
public static String createVPTokenWithDcqlId(String issuerSignedBase64, Map<String, Set<String>> requestedClaims, String dcqlId, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String vpTokenJson = OID4VPHandler.createVPTokenWithDcqlId(
    issuerSignedBase64,
    requestedClaims,
    "pid_credential",
    holderPrivateKey,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 2.10. createVPTokenWithDcqlId (explicit docType, deprecated)

### Class Name
`OID4VPHandler`

### Function Name
`createVPTokenWithDcqlId`

### Function Description
`Deprecated; will be removed in a future release. Same as createVPToken in 2.8 (explicit docType), but returns the VP Token wrapped in a JSON string {"<dcqlId>":["<vpToken>"]}. dcqlId is inserted without JSON escaping.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | null includes all claims |
| dcqlId | String | DCQL credential query identifier | **M** | Used as the JSON key |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **O** | null skips DeviceAuth |
| clientId | String | The verifier's client identifier | **O** | null omits DeviceAuth without error |
| nonce | String | Random nonce for session binding | **O** | null omits DeviceAuth without error |
| responseUri | String | The verifier's response URI | **O** | null omits DeviceAuth without error |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | JSON string {"dcqlId":["vpToken"]} | **M** | - |

### Function Declaration
```java
@Deprecated
public static String createVPTokenWithDcqlId(String issuerSignedBase64, String docType, Map<String, Set<String>> requestedClaims, String dcqlId, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String vpTokenJson = OID4VPHandler.createVPTokenWithDcqlId(
    issuerSignedBase64,
    MdocConstants.DocType.EUDI_PID_1,
    requestedClaims,
    "pid_credential",
    holderPrivateKey,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

# 3. Verification API List

## 3.1. MDocVerifier Constructor ()

### Class Name
`MDocVerifier`

### Function Name
`MDocVerifier`

### Function Description
`Creates an MDocVerifier instance without trusted root certificate chain validation. Signature verification is still performed using the public key extracted from the x5chain in the COSE_Sign1 header. Because that key is not checked against a trust anchor, this proves integrity only; use 3.2 to authenticate the issuer. requireDeviceAuth and requireValidityInfo start as false.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| - | - | No parameters | - | - |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocVerifier | A new MDocVerifier instance without PKI chain validation | **M** | - |

### Function Declaration
```java
public MDocVerifier()
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier();
```

## 3.2. MDocVerifier Constructor (List)

### Class Name
`MDocVerifier`

### Function Name
`MDocVerifier`

### Function Description
`Creates an MDocVerifier instance with trusted root certificates for full PKI certificate chain validation. The x5chain certificates are validated against the provided trusted root certificates using PKIX path building. Revocation is not checked.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| trustedRootCerts | List&lt;X509Certificate&gt; | Trusted root CA certificates for chain validation | **O** | null or an empty list disables chain validation |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocVerifier | A new MDocVerifier instance with PKI chain validation | **M** | - |

### Function Declaration
```java
public MDocVerifier(List<X509Certificate> trustedRootCerts)
```

### Function Usage
```java
CertificateFactory cf = CertificateFactory.getInstance("X.509");
X509Certificate rootCert = (X509Certificate) cf.generateCertificate(new FileInputStream("root-ca.pem"));

MDocVerifier verifier = new MDocVerifier(List.of(rootCert));
```

## 3.3. verifyWithX5c (String)

### Class Name
`MDocVerifier`

### Function Name
`verifyWithX5c`

### Function Description
`Static convenience method for basic mDoc verification using the x5chain public key. No certificate chain validation or DeviceAuth verification is performed.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64) throws MdocException
```

### Function Usage
```java
String vpToken = // Base64URL-encoded DeviceResponse
MDocVerifier.MDocClaimsSet claimsSet = MDocVerifier.verifyWithX5c(vpToken);
String familyName = claimsSet.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
```

## 3.4. verifyWithX5c (String, List)

### Class Name
`MDocVerifier`

### Function Name
`verifyWithX5c`

### Function Description
`Static convenience method for mDoc verification with trusted root certificate chain validation. The x5chain is validated against the provided trusted root certificates.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| trustedRootCerts | List&lt;X509Certificate&gt; | Trusted root CA certificates | **M** | For PKI chain validation |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64, List<X509Certificate> trustedRootCerts) throws MdocException
```

### Function Usage
```java
String vpToken = // Base64URL-encoded DeviceResponse
List<X509Certificate> trustedRoots = List.of(rootCaCert);

MDocVerifier.MDocClaimsSet claimsSet = MDocVerifier.verifyWithX5c(vpToken, trustedRoots);
```

## 3.5. verifyWithX5c (String, String, String, String)

### Class Name
`MDocVerifier`

### Function Name
`verifyWithX5c`

### Function Description
`Static convenience method for mDoc verification with DeviceAuth validation. Verifies both the IssuerAuth COSE_Sign1 signature and the DeviceAuth signature using the OID4VP SessionTranscript. No certificate chain validation is performed. requireDeviceAuth is false here, so a DeviceResponse without deviceSigned, deviceAuth or deviceSignature still passes; to reject it, use an instance with requireDeviceAuth(true) and verify (3.10).`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| clientId | String | The verifier's client identifier | **M** | Must match the value used during VP Token creation |
| nonce | String | Random nonce for session binding | **M** | Must match the value used during VP Token creation |
| responseUri | String | The verifier's response URI | **M** | Must match the value used during VP Token creation |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String vpToken = // Base64URL-encoded DeviceResponse

MDocVerifier.MDocClaimsSet claimsSet = MDocVerifier.verifyWithX5c(
    vpToken,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 3.6. verifyWithX5c (String, List, String, String, String)

### Class Name
`MDocVerifier`

### Function Name
`verifyWithX5c`

### Function Description
`Static convenience method for full mDoc verification with both trusted root certificate chain validation and DeviceAuth verification. This is the most comprehensive static verification method. As in 3.5, requireDeviceAuth is false, so a DeviceResponse without a deviceSignature still passes.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| trustedRootCerts | List&lt;X509Certificate&gt; | Trusted root CA certificates | **M** | For PKI chain validation |
| clientId | String | The verifier's client identifier | **M** | Must match the value used during VP Token creation |
| nonce | String | Random nonce for session binding | **M** | Must match the value used during VP Token creation |
| responseUri | String | The verifier's response URI | **M** | Must match the value used during VP Token creation |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64, List<X509Certificate> trustedRootCerts, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
String vpToken = // Base64URL-encoded DeviceResponse
List<X509Certificate> trustedRoots = List.of(rootCaCert);

MDocVerifier.MDocClaimsSet claimsSet = MDocVerifier.verifyWithX5c(
    vpToken,
    trustedRoots,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 3.7. requireDeviceAuth

### Class Name
`MDocVerifier`

### Function Name
`requireDeviceAuth`

### Function Description
`Sets whether DeviceAuth verification is mandatory. When set to true, verification will fail if DeviceAuth parameters (clientId, nonce, responseUri) are not provided or if the deviceSignature is missing. Returns the MDocVerifier instance for fluent chaining.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| require | boolean | Whether to require DeviceAuth | **M** | Default is false |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocVerifier | The same MDocVerifier instance for method chaining | **M** | Fluent API pattern |

### Function Declaration
```java
public MDocVerifier requireDeviceAuth(boolean require)
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true);
```

## 3.8. requireValidityInfo

### Class Name
`MDocVerifier`

### Function Name
`requireValidityInfo`

### Function Description
`Stores whether ValidityInfo verification is mandatory and returns the MDocVerifier instance for fluent chaining. In this version no verification method reads the flag, so validFrom and validUntil of the MSO are not checked whatever the value is. Check validityInfo in the application if expiry matters.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| require | boolean | Whether to require ValidityInfo | **M** | Default is false; currently has no effect |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocVerifier | The same MDocVerifier instance for method chaining | **M** | Fluent API pattern |

### Function Declaration
```java
public MDocVerifier requireValidityInfo(boolean require)
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true)
    .requireValidityInfo(true);
```

## 3.9. verify (String)

### Class Name
`MDocVerifier`

### Function Name
`verify`

### Function Description
`Verifies an mDoc DeviceResponse without DeviceAuth. Performs IssuerAuth COSE_Sign1 signature verification, IssuerSignedItem digest verification, and optionally certificate chain validation (if trustedRootCerts were provided). Only the first document is verified, an x5chain is required, and validityInfo is not checked. If requireDeviceAuth(true) is set, this overload always fails because no DeviceAuth parameters are given. Returns an MDocClaimsSet containing the verified claims.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public MDocClaimsSet verify(String mdocBase64) throws MdocException
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots);
MDocVerifier.MDocClaimsSet claimsSet = verifier.verify(vpToken);

String docType = claimsSet.getDocType();
Map<String, Object> allClaims = claimsSet.getClaims();
```

## 3.10. verify (String, String, String, String)

### Class Name
`MDocVerifier`

### Function Name
`verify`

### Function Description
`Verifies an mDoc DeviceResponse with full verification including DeviceAuth. Performs IssuerAuth COSE_Sign1 signature verification, IssuerSignedItem digest verification, certificate chain validation (if configured), and DeviceAuth signature verification using the OID4VP SessionTranscript. The deviceKey is extracted from the MSO to verify the DeviceAuth signature. DeviceAuth is checked only when clientId, nonce and responseUri are all non-null. If the document has no deviceSigned, deviceAuth or deviceSignature, verification still succeeds unless requireDeviceAuth(true) is set.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| clientId | String | The verifier's client identifier | **O** | null skips DeviceAuth (unless requireDeviceAuth is set) |
| nonce | String | Random nonce for session binding | **O** | null skips DeviceAuth |
| responseUri | String | The verifier's response URI | **O** | null skips DeviceAuth |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public MDocClaimsSet verify(String mdocBase64, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true);

MDocVerifier.MDocClaimsSet claimsSet = verifier.verify(
    vpToken,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);

String familyName = claimsSet.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
boolean hasBirthDate = claimsSet.hasClaim("eu.europa.ec.eudi.pid.1", "birth_date");
```

## 3.11. verify (String, String, String, String, byte[])

### Class Name
`MDocVerifier`

### Function Name
`verify`

### Function Description
`Verifies an mDoc DeviceResponse with DeviceAuth bound to the Verifier's response encryption key. Performs the same checks as verify (String, String, String, String), and places jwkThumbprint in OpenID4VPHandoverInfo [client_id, nonce, jwk_thumbprint, response_uri] when building the SessionTranscript. Use this overload when the Authorization Response was encrypted; a wallet computes the handover with the thumbprint, so omitting it makes DeviceAuth fail.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| clientId | String | The verifier's client identifier | **O** | null skips DeviceAuth (unless requireDeviceAuth is set) |
| nonce | String | Random nonce for session binding | **O** | null skips DeviceAuth |
| responseUri | String | The verifier's response URI | **O** | null skips DeviceAuth |
| jwkThumbprint | byte[] | SHA-256 JWK Thumbprint (RFC 7638) of the Verifier's public encryption key | **O** | null for a plaintext response (same as verify (String, String, String, String)) |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public MDocClaimsSet verify(String mdocBase64, String clientId, String nonce, String responseUri, byte[] jwkThumbprint) throws MdocException
```

### Function Usage
```java
// SHA-256 JWK Thumbprint (RFC 7638) of the encryption public key sent in the request
byte[] jwkThumbprint = ...;

MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true);

MDocVerifier.MDocClaimsSet claimsSet = verifier.verify(
    vpToken,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response",
    jwkThumbprint
);
```

## 3.12. verifyWithIssuerPublicKey (String, String)

### Class Name
`MDocVerifier`

### Function Name
`verifyWithIssuerPublicKey`

### Function Description
`Verifies a DID-native (kid-based) mso_mdoc against an issuer public key supplied by the caller. No x5chain is required. Performs IssuerAuth COSE_Sign1 signature verification and IssuerSignedItem digest verification. Certificate chain validation and DeviceAuth are not performed; verify holder binding separately with verifyDeviceAuthOnly. The caller resolves the issuer key, typically from the DID Document identified by extractIssuerKid. Only P-256 issuer keys are supported, and validityInfo is not checked.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| issuerPublicKeyBase64 | String | Issuer EC P-256 public key point | **M** | Base64 or Base64URL, compressed or uncompressed |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | Verified claims result with namespace-based access | **M** | - |

### Function Declaration
```java
public MDocClaimsSet verifyWithIssuerPublicKey(String mdocBase64, String issuerPublicKeyBase64) throws MdocException
```

### Function Usage
```java
String kid = MDocParser.extractIssuerKid(vpToken); // e.g. did:omn:issuer?versionId=1#assert
String issuerPublicKey = ...; // resolve the key referenced by kid from the issuer's DID Document

MDocVerifier verifier = new MDocVerifier();
MDocVerifier.MDocClaimsSet claimsSet = verifier.verifyWithIssuerPublicKey(vpToken, issuerPublicKey);

verifier.verifyDeviceAuthOnly(vpToken, clientId, nonce, responseUri);
```

## 3.13. verifyDeviceAuthOnly (String, String, String, String)

### Class Name
`MDocVerifier`

### Function Name
`verifyDeviceAuthOnly`

### Function Description
`Verifies only the DeviceAuth (holder binding) of an mDoc DeviceResponse, with no x5chain requirement. The DeviceAuth signature is checked with the deviceKey in the MSO against the OID4VP SessionTranscript. Use it together with verifyWithIssuerPublicKey for DID-native mso_mdoc, where verify cannot be used because it requires an x5chain. Calling this method enables requireDeviceAuth on the verifier instance, so a missing deviceSigned, deviceAuth or deviceSignature is an error.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| clientId | String | The verifier's client identifier | **M** | SessionTranscript input |
| nonce | String | Random nonce for session binding | **M** | SessionTranscript input |
| responseUri | String | The verifier's response URI | **M** | SessionTranscript input |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| void | - | - | Throws MdocException if DeviceAuth verification fails |

### Function Declaration
```java
public void verifyDeviceAuthOnly(String mdocBase64, String clientId, String nonce, String responseUri) throws MdocException
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier();
verifier.verifyDeviceAuthOnly(
    vpToken,
    "https://verifier.example.com",
    "random-nonce-value",
    "https://verifier.example.com/response"
);
```

## 3.14. verifyDeviceAuthOnly (String, String, String, String, byte[])

### Class Name
`MDocVerifier`

### Function Name
`verifyDeviceAuthOnly`

### Function Description
`Same as verifyDeviceAuthOnly (String, String, String, String), with the SessionTranscript bound to the Verifier's response encryption key through jwkThumbprint. Use this overload when the Authorization Response was encrypted.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL-encoded mDoc DeviceResponse | **M** | Must not be null or empty |
| clientId | String | The verifier's client identifier | **M** | SessionTranscript input |
| nonce | String | Random nonce for session binding | **M** | SessionTranscript input |
| responseUri | String | The verifier's response URI | **M** | SessionTranscript input |
| jwkThumbprint | byte[] | SHA-256 JWK Thumbprint (RFC 7638) of the Verifier's public encryption key | **O** | null for a plaintext response |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| void | - | - | Throws MdocException if DeviceAuth verification fails |

### Function Declaration
```java
public void verifyDeviceAuthOnly(String mdocBase64, String clientId, String nonce, String responseUri, byte[] jwkThumbprint) throws MdocException
```

### Function Usage
```java
MDocVerifier verifier = new MDocVerifier();
verifier.verifyDeviceAuthOnly(vpToken, clientId, nonce, responseUri, jwkThumbprint);
```

# 4. Parser API List

## 4.1. decodeBase64

### Class Name
`MDocParser`

### Function Name
`decodeBase64`

### Function Description
`Flexibly decodes a Base64URL or standard Base64 encoded string. Tries Base64URL decoding first, then falls back to standard Base64. Returns null if both attempts fail.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| input | String | Base64URL or Base64 encoded string | **M** | - |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| byte[] | Decoded byte array, or null if decoding fails | **O** | Returns null on failure |

### Function Declaration
```java
public static byte[] decodeBase64(String input)
```

### Function Usage
```java
byte[] decoded = MDocParser.decodeBase64(base64UrlEncodedMdoc);
if (decoded == null) {
    throw new RuntimeException("Failed to decode");
}
```

## 4.2. decodeDeviceResponse

### Class Name
`MDocParser`

### Function Name
`decodeDeviceResponse`

### Function Description
`Decodes a Base64-encoded string into a DeviceResponse CBOR object. Automatically handles CBOR tag 24 (embedded CBOR) wrapping by unwrapping the inner bytes.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL or Base64 encoded DeviceResponse | **M** | Must not be null |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| CBORObject | Decoded DeviceResponse CBOR structure | **M** | - |

### Function Declaration
```java
public static CBORObject decodeDeviceResponse(String mdocBase64) throws MdocException
```

### Function Usage
```java
CBORObject deviceResponse = MDocParser.decodeDeviceResponse(vpToken);
```

## 4.3. extractFirstDocument

### Class Name
`MDocParser`

### Function Name
`extractFirstDocument`

### Function Description
`Extracts the first Document from a DeviceResponse. Decodes the Base64 input, parses the DeviceResponse CBOR, and returns the first element of the "documents" array.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL or Base64 encoded DeviceResponse | **M** | Must contain at least one document |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| CBORObject | The first Document CBOR from the DeviceResponse | **M** | - |

### Function Declaration
```java
public static CBORObject extractFirstDocument(String mdocBase64) throws MdocException
```

### Function Usage
```java
CBORObject document = MDocParser.extractFirstDocument(vpToken);
String docType = document.get("docType").AsString();
```

## 4.4. extractIssuerAuth

> **Internal API:** Sections 4.4, 4.6, 4.7, and 4.8 describe package-private helpers used by the verifier. Applications outside `org.omnione.did.mdoc.core.oid4vp` cannot call them directly.

### Class Name
`MDocParser`

### Function Name
`extractIssuerAuth`

### Function Description
`Extracts the IssuerAuth (COSE_Sign1) from a Base64-encoded mDoc. Navigates through DeviceResponse -> documents[0] -> issuerSigned -> issuerAuth.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL or Base64 encoded DeviceResponse | **M** | Must contain issuerAuth |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| CBORObject | IssuerAuth COSE_Sign1 array [protectedHeader, unprotectedHeader, payload, signature] | **M** | - |

### Function Declaration
```java
static CBORObject extractIssuerAuth(String mdocBase64) throws MdocException
```

### Function Usage
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
// issuerAuth is a COSE_Sign1 structure
```

## 4.5. extractX5Chain

### Class Name
`MDocParser`

### Function Name
`extractX5Chain`

### Function Description
`Extracts the x5chain (COSE label 33) certificate bytes from the IssuerAuth of the first document in a Base64URL or Base64 encoded DeviceResponse. Checks the unprotected header first, then falls back to the protected header. Supports both single certificate (ByteString) and certificate chain (Array) formats. Throws MdocException if the DeviceResponse has no documents, issuerSigned or issuerAuth.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL or Base64 encoded DeviceResponse | **M** | Must contain issuerSigned.issuerAuth |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| List&lt;byte[]&gt; | List of DER-encoded X.509 certificate bytes, or null if there is no x5chain | **O** | First element is the leaf certificate |

### Function Declaration
```java
public static List<byte[]> extractX5Chain(String mdocBase64) throws MdocException
```

### Function Usage
```java
List<byte[]> x5chain = MDocParser.extractX5Chain(vpToken);

if (x5chain != null && !x5chain.isEmpty()) {
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    X509Certificate leafCert = (X509Certificate) cf.generateCertificate(
        new ByteArrayInputStream(x5chain.get(0)));
}
```

## 4.6. extractMSO

### Class Name
`MDocParser`

### Function Name
`extractMSO`

### Function Description
`Extracts the Mobile Security Object (MSO) from the IssuerAuth COSE_Sign1 payload. The payload (index 2) contains CBOR-encoded MSO bytes, optionally wrapped with tag 24. Automatically unwraps tag 24 if present.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerAuth | CBORObject | IssuerAuth COSE_Sign1 array | **M** | Payload must not be null |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| CBORObject | MSO CBOR map containing version, digestAlgorithm, valueDigests, deviceKeyInfo, validityInfo | **M** | - |

### Function Declaration
```java
static CBORObject extractMSO(CBORObject issuerAuth) throws MdocException
```

### Function Usage
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
CBORObject mso = MDocParser.extractMSO(issuerAuth);

String docType = mso.get("docType").AsString();
String digestAlg = mso.get("digestAlgorithm").AsString();
```

## 4.7. extractDeviceKey

### Class Name
`MDocParser`

### Function Name
`extractDeviceKey`

### Function Description
`Extracts the deviceKey COSE_Key from the MSO's deviceKeyInfo field. The deviceKey contains the holder's public key in COSE_Key format (kty, crv, x, y).`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mso | CBORObject | MSO CBOR map | **M** | Must contain deviceKeyInfo |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| CBORObject | COSE_Key map, or null if deviceKeyInfo is not present | **O** | COSE_Key with labels: 1(kty), -1(crv), -2(x), -3(y) |

### Function Declaration
```java
static CBORObject extractDeviceKey(CBORObject mso)
```

### Function Usage
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
CBORObject mso = MDocParser.extractMSO(issuerAuth);
CBORObject deviceKey = MDocParser.extractDeviceKey(mso);

if (deviceKey != null) {
    int kty = deviceKey.get(CBORObject.FromObject(1)).AsInt32Value();
    byte[] x = deviceKey.get(CBORObject.FromObject(-2)).GetByteString();
    byte[] y = deviceKey.get(CBORObject.FromObject(-3)).GetByteString();
}
```

## 4.8. cborToJavaObject

### Class Name
`MDocParser`

### Function Name
`cborToJavaObject`

### Function Description
`Converts a CBOR object to its corresponding Java type. Handles TextString, Integer, Boolean, ByteString, FloatingPoint, Array, and Map CBOR types. Tagged values are automatically untagged before conversion.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| cbor | CBORObject | CBOR object to convert | **M** | null returns null |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| Object | Java object: String, Integer/Long, Boolean, byte[], Double, List, Map, or String (toString for unknown) | **O** | Returns null if input is null |

### Function Declaration
```java
static Object cborToJavaObject(CBORObject cbor)
```

### Function Usage
```java
CBORObject cborValue = // some CBOR value
Object javaValue = MDocParser.cborToJavaObject(cborValue);

if (javaValue instanceof String str) {
    System.out.println("String value: " + str);
} else if (javaValue instanceof Integer num) {
    System.out.println("Integer value: " + num);
}
```

## 4.9. isDeviceResponse

### Class Name
`MDocParser`

### Function Name
`isDeviceResponse`

### Function Description
`Checks whether decoded bytes represent a CBOR DeviceResponse: a map, optionally wrapped in tag 24, with a non-empty "documents" array. It never throws and returns false on any parsing error.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| decoded | byte[] | Raw CBOR bytes, e.g. from decodeBase64 | **M** | - |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| boolean | true if the bytes are a DeviceResponse | **M** | false on any error |

### Function Declaration
```java
public static boolean isDeviceResponse(byte[] decoded)
```

### Function Usage
```java
byte[] decoded = MDocParser.decodeBase64(vpToken);
boolean isMdoc = decoded != null && MDocParser.isDeviceResponse(decoded);
```

## 4.10. extractDeviceKeyBytes

### Class Name
`MDocParser`

### Function Name
`extractDeviceKeyBytes`

### Function Description
`Extracts the holder deviceKey (COSE_Key) from the MSO of the first document in a DeviceResponse and returns it CBOR-encoded. The bytes are stable for a given key, so they can be hashed to build a holder identifier.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL or Base64 encoded DeviceResponse | **M** | Must contain issuerSigned.issuerAuth |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| byte[] | CBOR-encoded COSE_Key, or null if the MSO has no deviceKeyInfo | **O** | Throws MdocException if parsing fails |

### Function Declaration
```java
public static byte[] extractDeviceKeyBytes(String mdocBase64) throws MdocException
```

### Function Usage
```java
byte[] deviceKey = MDocParser.extractDeviceKeyBytes(vpToken);
if (deviceKey != null) {
    byte[] thumbprint = MessageDigest.getInstance("SHA-256").digest(deviceKey);
}
```

## 4.11. extractIssuerKid

### Class Name
`MDocParser`

### Function Name
`extractIssuerKid`

### Function Description
`Extracts the issuer kid (COSE header label 4) from the IssuerAuth COSE_Sign1 of a DID-native mso_mdoc. Checks the unprotected header first, then the protected header. A kid in the unprotected header is not covered by the signature, so use it only to look up the issuer key and then verify the signature with verifyWithIssuerPublicKey.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| mdocBase64 | String | Base64URL or Base64 encoded mDoc DeviceResponse | **M** | - |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Issuer kid (e.g. did:omn:issuer?versionId=1#assert) | **O** | null if absent or the mDoc cannot be parsed |

### Function Declaration
```java
public static String extractIssuerKid(String mdocBase64)
```

### Function Usage
```java
String kid = MDocParser.extractIssuerKid(vpToken);
if (kid != null) {
    // DID-native mso_mdoc: resolve the issuer key from the DID Document and call verifyWithIssuerPublicKey
}
```

# 5. Filter API List

## 5.1. filterNameSpaces

### Class Name
`IssuerSignedItemFilter`

### Function Name
`filterNameSpaces`

### Function Description
`Filters IssuerSignedItems by the requestedClaims map. The requestedClaims map uses namespace as the key and a set of elementIdentifiers as the value. If requestedClaims is null or empty, all items are returned unfiltered. If a namespace's set is empty, all elements in that namespace are included. Namespaces not present in requestedClaims are excluded entirely.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| nameSpaces | CBORObject | The nameSpaces CBOR map from IssuerSigned | **M** | Map of namespace to array of IssuerSignedItems |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | null or empty returns all |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| CBORObject | Filtered nameSpaces CBOR map | **M** | Empty map if input is null |

### Function Declaration
```java
public static CBORObject filterNameSpaces(CBORObject nameSpaces, Map<String, Set<String>> requestedClaims)
```

### Function Usage
```java
Map<String, Set<String>> requestedClaims = new HashMap<>();
requestedClaims.put("eu.europa.ec.eudi.pid.1", Set.of("family_name", "given_name", "birth_date"));

CBORObject filteredNameSpaces = IssuerSignedItemFilter.filterNameSpaces(nameSpaces, requestedClaims);
```

# 6. Interface List

## 6.1. CompactSigner

### Class Name
`CompactSigner`

### Function Name
`sign`

### Function Description
`Functional interface for wallet or HSM-based COSE signing. Implementations receive the key identifier and the hash of the to-be-signed data, and return the raw signature bytes. Used by OID4VCIssuer when signing mDoc credentials via external signing services (package org.omnione.did.mdoc.core.oid4vci). OID4VCIssuer passes the fragment of issuerKid (the part after '#') as keyId and the SHA-256 hash of the COSE Sig_structure as hash, then normalizes the result to raw R||S with the issuer certificate or DID public key (see 1.11). An MdocException thrown by the implementation propagates to the caller of issueCredential.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| keyId | String | The key identifier for the signing key | **M** | Identifies which key to use in the wallet/HSM |
| hash | byte[] | SHA-256 hash of the COSE Sig_structure | **M** | Pre-hashed to-be-signed bytes |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| byte[] | Raw signature bytes | **M** | May be R\|\|S (64 bytes), DER, or other formats (auto-refined) |

### Function Declaration
```java
@FunctionalInterface
public interface CompactSigner {
    byte[] sign(String keyId, byte[] hash) throws MdocException;
}
```

### Function Usage
```java
CompactSigner walletSigner = (keyId, hash) -> {
    // Delegate signing to wallet service
    return walletService.signWithKey(keyId, hash);
};

OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, "ES256");
```

# 7. Data Models

## 7.1. IssuerSignedDocument

### Class Name
`IssuerSignedDocument`

### Function Name
`IssuerSignedDocument`

### Function Description
`Data model holding the tagged MSO bytes and the list of IssuerSignedItems. Used internally during mDoc credential issuance to pass the prepared MSO and IssuerSignedItems between processing stages (package org.omnione.did.mdoc.datamodel). Lombok generates the getters and setters.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| taggedMsoBytes | byte[] | CBOR tag 24-wrapped MSO bytes | **M** | Ready for COSE signing |
| issuerSignedItems | List&lt;CBORObject&gt; | List of tag 24-wrapped IssuerSignedItem CBOR objects | **M** | Each item contains digestID, random, elementIdentifier, elementValue |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| IssuerSignedDocument | A new IssuerSignedDocument instance | **M** | - |

### Function Declaration
```java
public class IssuerSignedDocument {
    private byte[] taggedMsoBytes;
    private List<CBORObject> issuerSignedItems;

    public IssuerSignedDocument(byte[] taggedMsoBytes, List<CBORObject> issuerSignedItems)

    public byte[] getTaggedMsoBytes()
    public List<CBORObject> getIssuerSignedItems()
    public void setTaggedMsoBytes(byte[] taggedMsoBytes)
    public void setIssuerSignedItems(List<CBORObject> issuerSignedItems)
}
```

### Function Usage
```java
byte[] taggedMsoBytes = // prepared MSO bytes with tag 24
List<CBORObject> issuerSignedItems = // list of IssuerSignedItem CBOR objects

IssuerSignedDocument doc = new IssuerSignedDocument(taggedMsoBytes, issuerSignedItems);
byte[] msoBytes = doc.getTaggedMsoBytes();
List<CBORObject> items = doc.getIssuerSignedItems();
```

## 7.2. DeviceSignedDocument

### Class Name
`DeviceSignedDocument`

### Function Name
`DeviceSignedDocument`

### Function Description
`Data model representing a Document within a DeviceResponse, containing the docType, rebuilt issuerSigned CBOR, and deviceSigned CBOR. Provides methods to convert to a CBOR Document or a full DeviceResponse (package org.omnione.did.mdoc.datamodel). toDocument() returns {docType, issuerSigned, deviceSigned}, and toDeviceResponse() returns {version: "1.0", documents: [document], status: 0}. Lombok generates the getters and setters.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |
| issuerSigned | CBORObject | Rebuilt IssuerSigned CBOR containing filtered nameSpaces and issuerAuth | **M** | - |
| deviceSigned | CBORObject | DeviceSigned CBOR containing deviceNameSpaces and optional deviceAuth | **M** | - |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| DeviceSignedDocument | A new DeviceSignedDocument instance | **M** | - |

### Function Declaration
```java
public class DeviceSignedDocument {
    private String docType;
    private CBORObject issuerSigned;
    private CBORObject deviceSigned;

    public DeviceSignedDocument(String docType, CBORObject issuerSigned, CBORObject deviceSigned)

    public CBORObject toDocument()
    public CBORObject toDeviceResponse()
}
```

### Function Usage
```java
CBORObject issuerSigned = // rebuilt IssuerSigned CBOR
CBORObject deviceSigned = // DeviceSigned CBOR

DeviceSignedDocument doc = new DeviceSignedDocument("eu.europa.ec.eudi.pid.1", issuerSigned, deviceSigned);
CBORObject document = doc.toDocument();
CBORObject deviceResponse = doc.toDeviceResponse();
```

## 7.3. MDocClaimsSet

### Class Name
`MDocClaimsSet`

### Function Name
`MDocClaimsSet`

### Function Description
`Immutable data model representing the verified claims from an mDoc credential. Provides namespace-based access methods to retrieve claims by namespace and elementIdentifier. All maps are unmodifiable after construction. It is a nested static class of MDocVerifier, so outside code refers to it as MDocVerifier.MDocClaimsSet. Values are converted from CBOR as in 4.8: text to String, integers to Integer or Long, byte strings to byte[], arrays to List and maps to Map. Tags are removed, so full-date values such as birth_date are returned as String.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| docType | String | The document type (e.g., "eu.europa.ec.eudi.pid.1") | **M** | - |
| nameSpaces | Map&lt;String, Map&lt;String, Object&gt;&gt; | Namespace-keyed claims map | **M** | Wrapped in unmodifiable maps |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| MDocClaimsSet | A new immutable MDocClaimsSet instance | **M** | Inner class of MDocVerifier |

### Function Declaration
```java
public class MDocVerifier {
    public static class MDocClaimsSet {
        public MDocClaimsSet(String docType, Map<String, Map<String, Object>> nameSpaces)

        public String getDocType()
        public Map<String, Object> getClaims()
        public Map<String, Object> getNameSpaceClaims(String nameSpace)
        public Set<String> getNameSpaces()
        public Set<String> getElementIdentifiers(String nameSpace)
        public Object getClaim(String nameSpace, String elementIdentifier)
        public String getStringClaim(String nameSpace, String elementIdentifier)
        public Long getLongClaim(String nameSpace, String elementIdentifier)
        public Boolean getBooleanClaim(String nameSpace, String elementIdentifier)
        public boolean hasClaim(String nameSpace, String elementIdentifier)
    }
}
```

| Method | Description |
|--------|-------------|
| `getDocType()` | docType of the verified document, or null if absent |
| `getClaims()` | Claims of all namespaces merged into one unmodifiable map; for a duplicate elementIdentifier the later namespace wins |
| `getNameSpaceClaims(String nameSpace)` | Unmodifiable claims of one namespace; empty map if the namespace is absent |
| `getNameSpaces()` | Names of the namespaces in the document |
| `getElementIdentifiers(String nameSpace)` | elementIdentifiers of one namespace; empty set if the namespace is absent |
| `getClaim(String nameSpace, String elementIdentifier)` | Claim value, or null if absent |
| `getStringClaim(String nameSpace, String elementIdentifier)` | `toString()` of the claim value, or null if absent |
| `getLongClaim(String nameSpace, String elementIdentifier)` | Numeric claim value as Long; null if absent or not a number |
| `getBooleanClaim(String nameSpace, String elementIdentifier)` | Boolean claim value; null if absent or not a Boolean |
| `hasClaim(String nameSpace, String elementIdentifier)` | true if the element exists in the namespace |

### Function Usage
```java
// Obtained from MDocVerifier.verify() or MDocVerifier.verifyWithX5c()
MDocVerifier.MDocClaimsSet claimsSet = verifier.verify(vpToken, clientId, nonce, responseUri);

// Access document type
String docType = claimsSet.getDocType();

// Get all claims (flattened across namespaces)
Map<String, Object> allClaims = claimsSet.getClaims();

// Get claims for a specific namespace
Map<String, Object> pidClaims = claimsSet.getNameSpaceClaims("eu.europa.ec.eudi.pid.1");

// Get available namespaces
Set<String> namespaces = claimsSet.getNameSpaces();

// Get element identifiers for a namespace
Set<String> elements = claimsSet.getElementIdentifiers("eu.europa.ec.eudi.pid.1");

// Access individual claims with type-safe methods
String familyName = claimsSet.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
String givenName = claimsSet.getStringClaim("eu.europa.ec.eudi.pid.1", "given_name");
Long age = claimsSet.getLongClaim("eu.europa.ec.eudi.pid.1", "age_in_years");
Boolean isOver18 = claimsSet.getBooleanClaim("eu.europa.ec.eudi.pid.1", "age_over_18");

// Check if a claim exists
boolean hasBirthDate = claimsSet.hasClaim("eu.europa.ec.eudi.pid.1", "birth_date");
```

# 8. Auxiliary Utilities

These are auxiliary classes that support the SDK implementation. If a main API does the same job, using the main API is recommended.

## 8.1. KeyUtil

| Method | Description |
|--------|-------------|
| `public static PrivateKey getPrivateKeyObject(byte[] key)` | Creates an EC PrivateKey from PKCS8 DER bytes. Throws RuntimeException on invalid input |
| `public static PublicKey getPublicKeyObject(byte[] publicKeyBytes)` | Creates an EC PublicKey from X.509 SubjectPublicKeyInfo DER bytes. Throws RuntimeException on invalid input |
| `public static byte[] unCompressPublicKey(byte[] compressedPublicKey)` | Decodes a P-256 (secp256r1) point, compressed or uncompressed, and returns its X.509 SubjectPublicKeyInfo DER encoding. Throws RuntimeException (IllegalArgumentException for an invalid point) |
| `public static String calculateX5tS256(String base64Cert)` | Returns the Base64URL (no padding) SHA-256 thumbprint of a Base64 DER certificate. Throws IllegalArgumentException on invalid Base64 |

## 8.2. CoseSignatureUtils

| Method | Description |
|--------|-------------|
| `public static String mapCoseAlgToJca(int coseAlg)` | Maps a COSE algorithm to a JCA signature name: -7 to SHA256withECDSA, -35 to SHA384withECDSA, -36 to SHA512withECDSA. Any other value also returns SHA256withECDSA |
| `public static int getComponentLength(int coseAlg)` | Byte length of R and S: 32 for -7, 48 for -35, 66 for -36, and 32 for any other value |
| `public static byte[] convertRawToDer(byte[] rawSignature)` | Converts raw R‖S (split in half) to a DER ECDSA signature. It writes single-byte DER lengths, so it is correct for P-256 and P-384 but not for P-521 |
| `public static byte[] convertDerToRaw(byte[] derSignature, int coseAlg)` | Converts a DER ECDSA signature to raw R‖S using the component length of `coseAlg`. It assumes a short-form DER length, so P-521 signatures are not handled |
