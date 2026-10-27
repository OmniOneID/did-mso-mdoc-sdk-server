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
| Date           | 2026-10-27                 |
| Version        | v3.0.0                     |

| Version | Date       | Changes                  |
| ------- | ---------- | ------------------------ |
| v3.0.0  | 2026-03-03 | Initial version          |
| v3.0.0  | 2026-06-19 | Added DID-based IssuerAuth APIs and synchronized parser visibility |
| v3.0.0  | 2026-10-27 | Added DID-native verification APIs and JWK thumbprint binding for encrypted responses |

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
- [2. OID4VP API List](#2-oid4vp-api-list)
  - [2.1. createVPToken (auto-resolve docType)](#21-createvptoken-auto-resolve-doctype)
  - [2.2. createVPToken (auto-resolve docType, selective disclosure)](#22-createvptoken-auto-resolve-doctype-selective-disclosure)
  - [2.3. createVPToken (auto-resolve docType, with DeviceAuth)](#23-createvptoken-auto-resolve-doctype-with-deviceauth)
  - [2.4. createVPToken (auto-resolve docType, selective + DeviceAuth)](#24-createvptoken-auto-resolve-doctype-selective--deviceauth)
  - [2.5. createVPToken (explicit docType)](#25-createvptoken-explicit-doctype)
  - [2.6. createVPToken (explicit docType, selective disclosure)](#26-createvptoken-explicit-doctype-selective-disclosure)
  - [2.7. createVPToken (explicit docType, with DeviceAuth)](#27-createvptoken-explicit-doctype-with-deviceauth)
  - [2.8. createVPToken (explicit docType, selective + DeviceAuth)](#28-createvptoken-explicit-doctype-selective--deviceauth)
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

# 1. OID4VCI API List

## 1.1. OID4VCIssuer Constructor (PrivateKey, String)

### Class Name
`OID4VCIssuer`

### Function Name
`OID4VCIssuer`

### Function Description
`Creates an OID4VCIssuer instance with a direct private key and DID-based KID. The issuer identifier is extracted from the KID by removing query and fragment components.`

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
`Creates an OID4VCIssuer instance with a direct private key and X.509 certificate chain. The certificate chain is embedded in the COSE_Sign1 unprotected header as x5chain (label 33).`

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
`Creates an OID4VCIssuer instance with a wallet-based CompactSigner and DID-based KID. The CompactSigner delegates signing to an external wallet or HSM. The key ID fragment is extracted from the issuerKid after the '#' separator.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| compactSigner | CompactSigner | Functional interface for wallet/HSM-based signing | **M** | Must not be null |
| issuerKid | String | DID-based key identifier (e.g., "did:omn:issuer#key-1") | **M** | Must contain '#' separator |
| keyAlgorithm | String | The key algorithm identifier (e.g., "ES256") | **M** | Must not be null or empty |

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
`Creates an OID4VCIssuer instance with a wallet-based CompactSigner combined with X.509 certificate chain. This constructor supports both wallet/HSM signing delegation and X.509 PKI-based trust validation.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| compactSigner | CompactSigner | Functional interface for wallet/HSM-based signing | **M** | Must not be null |
| issuerKid | String | DID-based key identifier (e.g., "did:omn:issuer#key-1") | **M** | Must contain '#' separator |
| keyAlgorithm | String | The key algorithm identifier (e.g., "ES256") | **M** | Must not be null or empty |
| issuer | String | The issuer identifier | **M** | Must not be null or empty |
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
`Issues an mDoc credential using the CompactSigner. The holder's EC public key is embedded in the MSO deviceKeyInfo. The credentialType determines the docType and namespace (e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL"). Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderPublicKey | PublicKey | The holder's EC public key | **M** | Cast to ECPublicKey internally |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, "ES256");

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
`Issues an mDoc credential using the direct PrivateKey (not CompactSigner). The boolean parameter differentiates this overload. The holder's EC public key is embedded in the MSO deviceKeyInfo. Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderPublicKey | PublicKey | The holder's EC public key | **M** | Cast to ECPublicKey internally |
| isPrivateKey | boolean | Flag to select PrivateKey signing path | **M** | Set to true |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, boolean isPrivateKey) throws Exception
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
`Issues an mDoc credential using the CompactSigner with the holder's key provided as a JWK map. The JWK must contain "kty", "x", and "y" fields for EC keys. The JWK is converted to a COSE deviceKey and embedded in the MSO deviceKeyInfo. Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderJwk | Map&lt;String, Object&gt; | The holder's public key in JWK format | **M** | Must contain "kty" field |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk) throws Exception
```

### Function Usage
```java
OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, "ES256");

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
`Issues an mDoc credential using the direct PrivateKey (not CompactSigner) with the holder's key provided as a JWK map. The boolean parameter differentiates this overload. Returns a Base64URL-encoded IssuerSigned CBOR structure.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| credentialType | String | The document type identifier | **M** | e.g., "eu.europa.ec.eudi.pid.1" or "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | Key-value pairs of claims to include | **M** | Keys are elementIdentifiers |
| holderJwk | Map&lt;String, Object&gt; | The holder's public key in JWK format | **M** | Must contain "kty" field |
| isPrivateKey | boolean | Flag to select PrivateKey signing path | **M** | Set to true |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| String | Base64URL-encoded IssuerSigned CBOR | **M** | Without padding |

### Function Declaration
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, boolean isPrivateKey) throws Exception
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

Issues an mDoc whose IssuerAuth uses the COSE `kid` header rather than `x5chain`. This overload requires an issuer created with `CompactSigner`; `didPublicKey` is used to normalize the returned signature.

```java
public String issueCredential(
    String credentialType,
    Map<String, Object> subjectClaims,
    PublicKey holderPublicKey,
    String didPublicKey
) throws Exception
```

## 1.10. issueCredential (with JWK, DID public key)

Same DID-based IssuerAuth flow using the holder JWK as DeviceKeyInfo input.

```java
public String issueCredential(
    String credentialType,
    Map<String, Object> subjectClaims,
    Map<String, Object> holderJwk,
    String didPublicKey
) throws Exception
```

## 1.11. DID signature refinement

Converts a CompactSigner signature to the IEEE P1363 raw `R || S` representation using a DID verification-method public key.

```java
public static byte[] refineSignatureAdvanced(
    byte[] signature,
    byte[] toBeSignedHash,
    String didPublicKey
) throws Exception
```

## 1.12. Low-level generateMdoc overloads

These advanced APIs accept an already encoded DeviceKeyInfo and select CompactSigner with X.509, CompactSigner with DID, or direct PrivateKey signing.

```java
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
    CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain,
    String credentialType, String keyId) throws Exception

public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
    CompactSigner compactSigner, String issuerKid, String didPublicKey,
    String credentialType, String keyId) throws Exception

public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo,
    PrivateKey issuerPrivateKey, List<String> issuerX5cChain,
    String credentialType) throws Exception
```

## 1.13. Holder X.509 issuance status

The following public overload is reserved but currently throws `MdocException`; Holder X.509-based DeviceKeyInfo issuance is not implemented.

```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
    List<String> holderX5cChain) throws MdocException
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

# 2. OID4VP API List

## 2.1. createVPToken (auto-resolve docType)

### Class Name
`OID4VPHandler`

### Function Name
`createVPToken`

### Function Description
`Creates a VP Token containing all claims without DeviceAuth. The docType is automatically resolved from the first namespace in IssuerSigned (EUDI_PID_1 → eu.europa.ec.eudi.pid.1, ISO_18013_5_1 → org.iso.18013.5.1.mDL).`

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
`Creates a VP Token with selective disclosure filtering. The docType is automatically resolved from the namespace. Only the claims specified in requestedClaims are included. An empty set means all elements in that namespace are included.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **M** | Empty set includes all elements in namespace |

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
`Creates a VP Token containing all claims with DeviceAuth (COSE_Sign1 deviceSignature). The docType is automatically resolved from the namespace. The DeviceAuth binds the presentation to the OID4VP session using clientId, nonce, and responseUri to construct the SessionTranscript per Appendix B.3.4.`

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
| clientId | String | The verifier's client identifier | **O** | Required if holderPrivateKey is provided |
| nonce | String | Random nonce for session binding | **O** | Required if holderPrivateKey is provided |
| responseUri | String | The verifier's response URI | **O** | Required if holderPrivateKey is provided |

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
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **M** | Empty set includes all elements in namespace |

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
`Creates a VP Token containing all claims with DeviceAuth. The docType is explicitly provided by the caller.`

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
`Creates a VP Token with both selective disclosure and DeviceAuth. The docType is explicitly provided. This is the primary method that all other createVPToken overloads delegate to.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| issuerSignedBase64 | String | Base64URL-encoded IssuerSigned CBOR | **M** | Must not be null or empty |
| docType | String | Document type identifier | **M** | e.g., MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | Namespace to elementIdentifier filter | **O** | null includes all claims |
| holderPrivateKey | PrivateKey | The holder's EC private key for DeviceAuth signing | **O** | null skips DeviceAuth |
| clientId | String | The verifier's client identifier | **O** | Required if holderPrivateKey is provided |
| nonce | String | Random nonce for session binding | **O** | Required if holderPrivateKey is provided |
| responseUri | String | The verifier's response URI | **O** | Required if holderPrivateKey is provided |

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

# 3. Verification API List

## 3.1. MDocVerifier Constructor ()

### Class Name
`MDocVerifier`

### Function Name
`MDocVerifier`

### Function Description
`Creates an MDocVerifier instance without trusted root certificate chain validation. Signature verification is still performed using the public key extracted from the x5chain in the COSE_Sign1 header.`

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
`Creates an MDocVerifier instance with trusted root certificates for full PKI certificate chain validation. The x5chain certificates are validated against the provided trusted root certificates using PKIX path building.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| trustedRootCerts | List&lt;X509Certificate&gt; | Trusted root CA certificates for chain validation | **M** | null disables chain validation |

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
`Static convenience method for mDoc verification with DeviceAuth validation. Verifies both the IssuerAuth COSE_Sign1 signature and the DeviceAuth signature using the OID4VP SessionTranscript. No certificate chain validation is performed.`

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
`Static convenience method for full mDoc verification with both trusted root certificate chain validation and DeviceAuth verification. This is the most comprehensive static verification method.`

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
`Sets whether ValidityInfo verification is mandatory. Returns the MDocVerifier instance for fluent chaining.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| require | boolean | Whether to require ValidityInfo | **M** | Default is false |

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
`Verifies an mDoc DeviceResponse without DeviceAuth. Performs IssuerAuth COSE_Sign1 signature verification, IssuerSignedItem digest verification, and optionally certificate chain validation (if trustedRootCerts were provided). Returns an MDocClaimsSet containing the verified claims.`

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
`Verifies an mDoc DeviceResponse with full verification including DeviceAuth. Performs IssuerAuth COSE_Sign1 signature verification, IssuerSignedItem digest verification, certificate chain validation (if configured), and DeviceAuth signature verification using the OID4VP SessionTranscript. The deviceKey is extracted from the MSO to verify the DeviceAuth signature.`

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
`Verifies a DID-native (kid-based) mso_mdoc against an issuer public key supplied by the caller. No x5chain is required. Performs IssuerAuth COSE_Sign1 signature verification and IssuerSignedItem digest verification. Certificate chain validation and DeviceAuth are not performed; verify holder binding separately with verifyDeviceAuthOnly. The caller resolves the issuer key, typically from the DID Document identified by extractIssuerKid.`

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
`Extracts the x5chain (label 33) certificate bytes from a COSE_Sign1 structure. Checks the unprotected header first, then falls back to the protected header. Supports both single certificate (ByteString) and certificate chain (Array) formats.`

### Input Parameters
| Parameter | Type | Description | **M/O** | **Notes** |
|-----------|------|-------------|---------|-----------|
| coseSign1 | CBORObject | COSE_Sign1 array structure | **M** | Must have at least 4 elements |

### Output Parameters
| Type | Description | **M/O** | **Notes** |
|------|-------------|---------|-----------|
| List&lt;byte[]&gt; | List of DER-encoded X.509 certificate bytes, or null if not found | **O** | First element is the leaf certificate |

### Function Declaration
```java
public static List<byte[]> extractX5Chain(CBORObject coseSign1)
```

### Function Usage
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
List<byte[]> x5chain = MDocParser.extractX5Chain(issuerAuth);

CertificateFactory cf = CertificateFactory.getInstance("X.509");
X509Certificate leafCert = (X509Certificate) cf.generateCertificate(
    new ByteArrayInputStream(x5chain.get(0)));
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

Checks whether decoded CBOR bytes represent a DeviceResponse wrapper.

```java
public static boolean isDeviceResponse(byte[] decoded)
```

## 4.10. extractDeviceKeyBytes

Extracts the encoded device public key from the MSO contained in an mDoc or DeviceResponse.

```java
public static byte[] extractDeviceKeyBytes(String mdocBase64) throws MdocException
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
`Functional interface for wallet or HSM-based COSE signing. Implementations receive the key identifier and the hash of the to-be-signed data, and return the raw signature bytes. Used by OID4VCIssuer when signing mDoc credentials via external signing services.`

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
`Data model holding the tagged MSO bytes and the list of IssuerSignedItems. Used internally during mDoc credential issuance to pass the prepared MSO and IssuerSignedItems between processing stages.`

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
`Data model representing a Document within a DeviceResponse, containing the docType, rebuilt issuerSigned CBOR, and deviceSigned CBOR. Provides methods to convert to a CBOR Document or a full DeviceResponse.`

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
`Immutable data model representing the verified claims from an mDoc credential. Provides namespace-based access methods to retrieve claims by namespace and elementIdentifier. All maps are unmodifiable after construction.`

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
```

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
