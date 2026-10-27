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

| 항목 | 내용 |
|------|------|
| 주제 | MSO MDOC SDK Server API |
| 작성 | 오픈소스개발팀 |
| 일자 | 2026-10-27 |
| 버전 | v3.0.0 |

| 버전 | 일자 | 변경 내용 |
|------|------|-----------|
| v3.0.0 | 2026-03-03 | 초안 작성 |
| v3.0.0 | 2026-06-19 | DID 기반 IssuerAuth API 추가 및 Parser 접근 수준 동기화 |
| v3.0.0 | 2026-10-27 | DID 기반 검증 API 및 암호화 응답용 JWK Thumbprint 바인딩 추가 |

<br>

# 목차

- [1. OID4VCIssuer](#1-oid4vcissuer)
  - [1.1. OID4VCIssuer (Constructor - PrivateKey, KID)](#11-oid4vcissuer-constructor---privatekey-kid)
  - [1.2. OID4VCIssuer (Constructor - PrivateKey, X5C)](#12-oid4vcissuer-constructor---privatekey-x5c)
  - [1.3. OID4VCIssuer (Constructor - CompactSigner, KID)](#13-oid4vcissuer-constructor---compactsigner-kid)
  - [1.4. OID4VCIssuer (Constructor - CompactSigner, X5C)](#14-oid4vcissuer-constructor---compactsigner-x5c)
  - [1.5. issueCredential (PublicKey)](#15-issuecredential-publickey)
  - [1.6. issueCredential (PublicKey, PrivateKey)](#16-issuecredential-publickey-privatekey)
  - [1.7. issueCredential (JWK)](#17-issuecredential-jwk)
  - [1.8. issueCredential (JWK, PrivateKey)](#18-issuecredential-jwk-privatekey)
  - [1.9. issueCredential (PublicKey, DID Public Key)](#19-issuecredential-publickey-did-public-key)
  - [1.10. issueCredential (JWK, DID Public Key)](#110-issuecredential-jwk-did-public-key)
  - [1.11. DID Signature 보정](#111-did-signature-보정)
  - [1.12. Low-level generateMdoc Overload](#112-low-level-generatemdoc-overload)
  - [1.13. Holder X.509 발급 지원 상태](#113-holder-x509-발급-지원-상태)
  - [1.14. 서명된 MSO 확장 필드](#114-서명된-mso-확장-필드)
- [2. OID4VPHandler](#2-oid4vphandler)
  - [2.1. createVPToken (docType 자동 결정)](#21-createvptoken-doctype-자동-결정)
  - [2.2. createVPToken (docType 자동 결정, Selective Disclosure)](#22-createvptoken-doctype-자동-결정-selective-disclosure)
  - [2.3. createVPToken (docType 자동 결정, DeviceAuth)](#23-createvptoken-doctype-자동-결정-deviceauth)
  - [2.4. createVPToken (docType 자동 결정, Selective + DeviceAuth)](#24-createvptoken-doctype-자동-결정-selective--deviceauth)
  - [2.5. createVPToken (docType 지정)](#25-createvptoken-doctype-지정)
  - [2.6. createVPToken (docType 지정, Selective Disclosure)](#26-createvptoken-doctype-지정-selective-disclosure)
  - [2.7. createVPToken (docType 지정, DeviceAuth)](#27-createvptoken-doctype-지정-deviceauth)
  - [2.8. createVPToken (docType 지정, Selective + DeviceAuth)](#28-createvptoken-doctype-지정-selective--deviceauth)
- [3. MDocVerifier](#3-mdocverifier)
  - [3.1. MDocVerifier (기본 생성자)](#31-mdocverifier-기본-생성자)
  - [3.2. MDocVerifier (TrustedRoot 생성자)](#32-mdocverifier-trustedroot-생성자)
  - [3.3. verifyWithX5c (기본 검증)](#33-verifywithx5c-기본-검증)
  - [3.4. verifyWithX5c (TrustedRoot 검증)](#34-verifywithx5c-trustedroot-검증)
  - [3.5. verifyWithX5c (DeviceAuth 검증)](#35-verifywithx5c-deviceauth-검증)
  - [3.6. verifyWithX5c (전체 검증)](#36-verifywithx5c-전체-검증)
  - [3.7. requireDeviceAuth](#37-requiredeviceauth)
  - [3.8. requireValidityInfo](#38-requirevalidityinfo)
  - [3.9. verify (기본)](#39-verify-기본)
  - [3.10. verify (DeviceAuth 포함)](#310-verify-deviceauth-포함)
  - [3.11. verify (DeviceAuth, 응답 암호화 키 포함)](#311-verify-deviceauth-응답-암호화-키-포함)
  - [3.12. verifyWithIssuerPublicKey (DID 기반 검증)](#312-verifywithissuerpublickey-did-기반-검증)
  - [3.13. verifyDeviceAuthOnly (기본)](#313-verifydeviceauthonly-기본)
  - [3.14. verifyDeviceAuthOnly (응답 암호화 키 포함)](#314-verifydeviceauthonly-응답-암호화-키-포함)
- [4. MDocParser](#4-mdocparser)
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
- [5. IssuerSignedItemFilter](#5-issuersigneditemfilter)
  - [5.1. filterNameSpaces](#51-filternamespaces)
- [인터페이스 목록](#인터페이스-목록)
- [데이터 모델](#데이터-모델)

<br>

# APIs

## 1. OID4VCIssuer

OID4VCIssuer 클래스는 mso-MDOC(Mobile Security Object for Mobile Document) 발급을 위한 클래스이다. OID4VCI(OpenID for Verifiable Credential Issuance) 프로토콜에 따라 발급자가 ISO/IEC 18013-5 기반의 mDoc 크레덴셜을 생성할 수 있다.

### 1.1. OID4VCIssuer (Constructor - PrivateKey, KID)

### 클래스명
`OID4VCIssuer`

### 함수명
`OID4VCIssuer`

### 함수 설명
`발급자의 개인키와 KID(Key Identifier)로 OID4VCIssuer 인스턴스를 생성한다. KID에서 DID URL 형식의 issuer를 자동 추출한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerPrivateKey | PrivateKey | 발급자의 서명용 개인키 (ECPrivateKey) | M | COSE Sign1 서명에 사용 |
| issuerKid | String | 발급자의 Key Identifier | M | DID URL 형식 (예: "did:omn:issuer#assert") |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| OID4VCIssuer | OID4VCIssuer 인스턴스 | M | 생성자 |

### 함수 선언부
```java
public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuerKid)
```

### 사용 예시
```java
// EC 개인키 로드
PrivateKey issuerPrivateKey = ...; // ECPrivateKey
String issuerKid = "did:omn:issuer#assert";

OID4VCIssuer issuer = new OID4VCIssuer(issuerPrivateKey, issuerKid);
```

<br>

### 1.2. OID4VCIssuer (Constructor - PrivateKey, X5C)

### 클래스명
`OID4VCIssuer`

### 함수명
`OID4VCIssuer`

### 함수 설명
`발급자의 개인키와 X.509 인증서 체인으로 OID4VCIssuer 인스턴스를 생성한다. COSE Sign1의 unprotected header에 x5chain을 포함시킨다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerPrivateKey | PrivateKey | 발급자의 서명용 개인키 (ECPrivateKey) | M | COSE Sign1 서명에 사용 |
| issuer | String | 발급자 식별자 | M | DID URL 형식 |
| issuerX5cChain | List&lt;String&gt; | X.509 인증서 체인 (Base64 인코딩) | M | 리프 인증서가 첫 번째 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| OID4VCIssuer | OID4VCIssuer 인스턴스 | M | 생성자 |

### 함수 선언부
```java
public OID4VCIssuer(PrivateKey issuerPrivateKey, String issuer, List<String> issuerX5cChain)
```

### 사용 예시
```java
PrivateKey issuerPrivateKey = ...; // ECPrivateKey
String issuer = "did:omn:issuer";
String issuerCertBase64 = Base64.getEncoder().encodeToString(issuerCert.getEncoded());
List<String> x5cChain = List.of(issuerCertBase64);

OID4VCIssuer oid4vcIssuer = new OID4VCIssuer(issuerPrivateKey, issuer, x5cChain);
```

<br>

### 1.3. OID4VCIssuer (Constructor - CompactSigner, KID)

### 클래스명
`OID4VCIssuer`

### 함수명
`OID4VCIssuer`

### 함수 설명
`CompactSigner(월렛 기반 서명)와 KID로 OID4VCIssuer 인스턴스를 생성한다. Server Wallet 등 외부 서명 모듈을 사용할 때 활용한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| compactSigner | CompactSigner | 외부 서명 함수형 인터페이스 | M | sign(keyId, hash) 구현 |
| issuerKid | String | 발급자의 Key Identifier | M | DID URL 형식 (예: "did:omn:issuer#assert") |
| keyAlgorithm | String | 키 알고리즘명 | M | 예: "Secp256r1" |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| OID4VCIssuer | OID4VCIssuer 인스턴스 | M | 생성자 |

### 함수 선언부
```java
public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm)
```

### 사용 예시
```java
CompactSigner signer = (keyId, hash) -> {
    return walletManager.generateCompactSignatureFromHash(keyId, hash);
};

String issuerKid = "did:omn:issuer#assert";
OID4VCIssuer issuer = new OID4VCIssuer(signer, issuerKid, "Secp256r1");
```

<br>

### 1.4. OID4VCIssuer (Constructor - CompactSigner, X5C)

### 클래스명
`OID4VCIssuer`

### 함수명
`OID4VCIssuer`

### 함수 설명
`CompactSigner와 X.509 인증서 체인으로 OID4VCIssuer 인스턴스를 생성한다. 월렛 기반 서명과 인증서 체인 검증을 동시에 지원한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| compactSigner | CompactSigner | 외부 서명 함수형 인터페이스 | M | sign(keyId, hash) 구현 |
| issuerKid | String | 발급자의 Key Identifier | M | DID URL 형식 |
| keyAlgorithm | String | 키 알고리즘명 | M | 예: "Secp256r1" |
| issuer | String | 발급자 식별자 | M | DID URL 형식 |
| issuerX5cChain | List&lt;String&gt; | X.509 인증서 체인 (Base64 인코딩) | M | 리프 인증서가 첫 번째 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| OID4VCIssuer | OID4VCIssuer 인스턴스 | M | 생성자 |

### 함수 선언부
```java
public OID4VCIssuer(CompactSigner compactSigner, String issuerKid, String keyAlgorithm, String issuer, List<String> issuerX5cChain)
```

### 사용 예시
```java
CompactSigner signer = (keyId, hash) -> {
    return walletManager.generateCompactSignatureFromHash(keyId, hash);
};

String issuerKid = "did:omn:issuer#assert";
String issuerCertBase64 = Base64.getEncoder().encodeToString(issuerCert.getEncoded());
List<String> x5cChain = List.of(issuerCertBase64);

OID4VCIssuer issuer = new OID4VCIssuer(signer, issuerKid, "Secp256r1", "did:omn:issuer", x5cChain);
```

<br>

### 1.5. issueCredential (PublicKey)

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`EC 공개키를 이용하여 mDoc 크레덴셜을 발급한다. CompactSigner 기반으로 서명하며, 홀더의 공개키를 DeviceKeyInfo에 포함시킨다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderPublicKey | PublicKey | 홀더의 EC 공개키 | M | DeviceKeyInfo에 포함 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey) throws Exception
```

### 사용 예시
```java
Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "Kim");
claims.put("given_name", "Raon");
claims.put("birth_date", "1990-01-15");
claims.put("age_over_18", true);
claims.put("issuing_country", "KR");

String issuerSignedBase64 = issuer.issueCredential(
    "eu.europa.ec.eudi.pid.1",
    claims,
    holderKeyPair.getPublic()
);
```

<br>

### 1.6. issueCredential (PublicKey, PrivateKey)

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`EC 공개키를 이용하여 mDoc 크레덴셜을 발급한다. 직접 PrivateKey를 사용하여 COSE Sign1 서명을 수행한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderPublicKey | PublicKey | 홀더의 EC 공개키 | M | DeviceKeyInfo에 포함 |
| isPrivateKey | boolean | PrivateKey 사용 플래그 | M | true로 설정 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, boolean isPrivateKey) throws Exception
```

### 사용 예시
```java
Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "Kim");
claims.put("given_name", "Raon");

String issuerSignedBase64 = issuer.issueCredential(
    "eu.europa.ec.eudi.pid.1",
    claims,
    holderKeyPair.getPublic(),
    true
);
```

<br>

### 1.7. issueCredential (JWK)

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`JWK 형식의 홀더 키를 이용하여 mDoc 크레덴셜을 발급한다. CompactSigner 기반으로 서명한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderJwk | Map&lt;String, Object&gt; | 홀더의 JWK 맵 | M | kty, crv, x, y 필드 필수 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk) throws Exception
```

### 사용 예시
```java
Map<String, Object> holderJwk = new LinkedHashMap<>();
holderJwk.put("kty", "EC");
holderJwk.put("crv", "P-256");
holderJwk.put("x", "base64url-encoded-x-coordinate");
holderJwk.put("y", "base64url-encoded-y-coordinate");

Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "Kim");
claims.put("given_name", "Raon");

String issuerSignedBase64 = issuer.issueCredential(
    "eu.europa.ec.eudi.pid.1",
    claims,
    holderJwk
);
```

<br>

### 1.8. issueCredential (JWK, PrivateKey)

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`JWK 형식의 홀더 키를 이용하여 mDoc 크레덴셜을 발급한다. 직접 PrivateKey를 사용하여 COSE Sign1 서명을 수행한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderJwk | Map&lt;String, Object&gt; | 홀더의 JWK 맵 | M | kty, crv, x, y 필드 필수 |
| isPrivateKey | boolean | PrivateKey 사용 플래그 | M | true로 설정 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, boolean isPrivateKey) throws Exception
```

### 사용 예시
```java
Map<String, Object> holderJwk = new LinkedHashMap<>();
holderJwk.put("kty", "EC");
holderJwk.put("crv", "P-256");
holderJwk.put("x", "base64url-encoded-x-coordinate");
holderJwk.put("y", "base64url-encoded-y-coordinate");

Map<String, Object> claims = new LinkedHashMap<>();
claims.put("family_name", "Kim");

String issuerSignedBase64 = issuer.issueCredential(
    "eu.europa.ec.eudi.pid.1",
    claims,
    holderJwk,
    true
);
```

<br>

### 1.9. issueCredential (PublicKey, DID Public Key)

`x5chain` 대신 COSE `kid` Header를 사용하는 IssuerAuth로 mDoc을 발급합니다. `CompactSigner`로 생성한 Issuer가 필요하며 `didPublicKey`는 반환된 서명을 정규화하는 데 사용됩니다.

```java
public String issueCredential(
    String credentialType,
    Map<String, Object> subjectClaims,
    PublicKey holderPublicKey,
    String didPublicKey
) throws Exception
```

### 1.10. issueCredential (JWK, DID Public Key)

Holder JWK를 DeviceKeyInfo 입력으로 사용하는 DID 기반 IssuerAuth 발급 API입니다.

```java
public String issueCredential(
    String credentialType,
    Map<String, Object> subjectClaims,
    Map<String, Object> holderJwk,
    String didPublicKey
) throws Exception
```

### 1.11. DID Signature 보정

DID Verification Method Public Key를 사용하여 CompactSigner 서명을 IEEE P1363 raw `R || S` 형식으로 변환합니다.

```java
public static byte[] refineSignatureAdvanced(
    byte[] signature,
    byte[] toBeSignedHash,
    String didPublicKey
) throws Exception
```

### 1.12. Low-level generateMdoc Overload

이미 Encode된 DeviceKeyInfo를 받아 CompactSigner+X.509, CompactSigner+DID 또는 PrivateKey 서명 방식을 선택하는 고급 API입니다.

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

### 1.13. Holder X.509 발급 지원 상태

다음 public overload는 예약돼 있지만 현재 `MdocException`을 발생시킵니다. Holder X.509 기반 DeviceKeyInfo 발급은 아직 구현되지 않았습니다.

```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims,
    List<String> holderX5cChain) throws MdocException
```

### 1.14. 서명된 MSO 확장 필드

PublicKey 및 JWK 기반 발급 API에는 마지막 파라미터로
`Map<String, Object> msoExtensions`를 받는 오버로드가 제공됩니다. 각
항목은 Mobile Security Object에 직접 인코딩되므로 IssuerAuth 서명 범위에
포함됩니다. 기존 오버로드는 호환성을 유지하며 빈 확장 Map을 사용합니다.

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

확장 필드 이름은 비어 있을 수 없으며 `version`, `digestAlgorithm`,
`valueDigests`, `deviceKeyInfo`, `docType`, `validityInfo` 등 표준 MSO
필드를 덮어쓸 수 없습니다. 확장 Map은 `null`일 수 없습니다.

## 2. OID4VPHandler

OID4VPHandler 클래스는 OID4VP(OpenID for Verifiable Presentation) 프로토콜에 따라 mDoc 크레덴셜의 VP Token을 생성하는 클래스이다. Selective Disclosure 및 DeviceAuth(기기 인증)를 지원한다.

### 2.1. createVPToken (docType 자동 결정)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`모든 클레임을 포함하고 DeviceAuth 없이 VP Token을 생성한다. docType은 IssuerSigned의 첫 번째 네임스페이스에서 자동 결정된다 (EUDI_PID_1 → eu.europa.ec.eudi.pid.1, ISO_18013_5_1 → org.iso.18013.5.1.mDL).`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "..."; // Base64URL 인코딩된 IssuerSigned
String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64);
```

<br>

### 2.2. createVPToken (docType 자동 결정, Selective Disclosure)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`요청된 클레임만 포함하여 VP Token을 생성한다. docType은 네임스페이스에서 자동 결정된다. Selective Disclosure를 통해 필요한 elementIdentifier만 선택적으로 제출할 수 있다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | M | 빈 Set이면 해당 네임스페이스 전체 포함 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, Map<String, Set<String>> requestedClaims) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";

// family_name, age_over_18만 선택적 제출
Map<String, Set<String>> requestedClaims = Map.of(
    "eu.europa.ec.eudi.pid.1",
    Set.of("family_name", "age_over_18")
);

String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64, requestedClaims);
```

<br>

### 2.3. createVPToken (docType 자동 결정, DeviceAuth)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`전체 클레임과 DeviceAuth를 포함하여 VP Token을 생성한다. docType은 네임스페이스에서 자동 결정된다. OID4VP SessionTranscript 기반의 COSE Sign1 DeviceSignature를 포함한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | M | DeviceSignature 서명에 사용 |
| clientId | String | Verifier의 클라이언트 ID | M | SessionTranscript에 포함 |
| nonce | String | 검증 요청 nonce | M | SessionTranscript에 포함 |
| responseUri | String | 응답 URI | M | SessionTranscript에 포함 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token (DeviceAuth 포함) |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";
PrivateKey holderPrivateKey = holderKeyPair.getPrivate();
String clientId = "decentralized_identifier:did:omn:verifier";
String nonce = "test-nonce-12345";
String responseUri = "https://omnione.org/verifier/response";

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    holderPrivateKey,
    clientId,
    nonce,
    responseUri
);
```

<br>

### 2.4. createVPToken (docType 자동 결정, Selective + DeviceAuth)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`선택적 공개(Selective Disclosure)와 DeviceAuth를 모두 포함하여 VP Token을 생성한다. docType은 네임스페이스에서 자동 결정된다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | null이면 전체 클레임 포함 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | O | null이면 DeviceAuth 생략 |
| clientId | String | Verifier의 클라이언트 ID | O | DeviceAuth 사용시 필수 |
| nonce | String | 검증 요청 nonce | O | DeviceAuth 사용시 필수 |
| responseUri | String | 응답 URI | O | DeviceAuth 사용시 필수 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, Map<String, Set<String>> requestedClaims, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";

Map<String, Set<String>> requestedClaims = Map.of(
    "eu.europa.ec.eudi.pid.1",
    Set.of("family_name", "age_over_18")
);

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    requestedClaims,
    holderKeyPair.getPrivate(),
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response"
);
```

<br>

### 2.5. createVPToken (docType 지정)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`모든 클레임을 포함하고 DeviceAuth 없이 VP Token을 생성한다. docType을 명시적으로 지정한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, String docType) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";
String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64, MdocConstants.DocType.EUDI_PID_1);
```

<br>

### 2.6. createVPToken (docType 지정, Selective Disclosure)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`요청된 클레임만 포함하여 VP Token을 생성한다. docType을 명시적으로 지정한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | M | 빈 Set이면 해당 네임스페이스 전체 포함 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, String docType, Map<String, Set<String>> requestedClaims) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";

Map<String, Set<String>> requestedClaims = Map.of(
    "eu.europa.ec.eudi.pid.1",
    Set.of("family_name", "age_over_18")
);

String vpToken = OID4VPHandler.createVPToken(issuerSignedBase64, MdocConstants.DocType.EUDI_PID_1, requestedClaims);
```

<br>

### 2.7. createVPToken (docType 지정, DeviceAuth)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`전체 클레임과 DeviceAuth를 포함하여 VP Token을 생성한다. docType을 명시적으로 지정한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | M | DeviceSignature 서명에 사용 |
| clientId | String | Verifier의 클라이언트 ID | M | SessionTranscript에 포함 |
| nonce | String | 검증 요청 nonce | M | SessionTranscript에 포함 |
| responseUri | String | 응답 URI | M | SessionTranscript에 포함 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token (DeviceAuth 포함) |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, String docType, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    MdocConstants.DocType.EUDI_PID_1,
    holderKeyPair.getPrivate(),
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response"
);
```

<br>

### 2.8. createVPToken (docType 지정, Selective + DeviceAuth)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`선택적 공개(Selective Disclosure)와 DeviceAuth를 모두 포함하여 VP Token을 생성한다. docType을 명시적으로 지정한다. 모든 createVPToken 오버로드가 최종적으로 위임하는 primary 메서드이다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | null이면 전체 클레임 포함 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | O | null이면 DeviceAuth 생략 |
| clientId | String | Verifier의 클라이언트 ID | O | DeviceAuth 사용시 필수 |
| nonce | String | 검증 요청 nonce | O | DeviceAuth 사용시 필수 |
| responseUri | String | 응답 URI | O | DeviceAuth 사용시 필수 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 DeviceResponse CBOR 문자열 | M | VP Token |

### 함수 선언부
```java
public static String createVPToken(String issuerSignedBase64, String docType, Map<String, Set<String>> requestedClaims, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String issuerSignedBase64 = "...";

Map<String, Set<String>> requestedClaims = Map.of(
    "eu.europa.ec.eudi.pid.1",
    Set.of("family_name", "age_over_18")
);

String vpToken = OID4VPHandler.createVPToken(
    issuerSignedBase64,
    MdocConstants.DocType.EUDI_PID_1,
    requestedClaims,
    holderKeyPair.getPrivate(),
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response"
);
```

<br>

## 3. MDocVerifier

MDocVerifier 클래스는 mDoc 크레덴셜의 서명 검증, 인증서 체인 검증, IssuerSignedItem 다이제스트 검증, DeviceAuth 검증을 수행하는 클래스이다.

### 3.1. MDocVerifier (기본 생성자)

### 클래스명
`MDocVerifier`

### 함수명
`MDocVerifier`

### 함수 설명
`기본 MDocVerifier 인스턴스를 생성한다. 신뢰 루트 인증서 없이 생성하며, 인증서 체인 검증은 수행하지 않는다.`

### 입력 파라미터

없음

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocVerifier | MDocVerifier 인스턴스 | M | 생성자 |

### 함수 선언부
```java
public MDocVerifier()
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier();
```

<br>

### 3.2. MDocVerifier (TrustedRoot 생성자)

### 클래스명
`MDocVerifier`

### 함수명
`MDocVerifier`

### 함수 설명
`신뢰 루트 인증서 목록으로 MDocVerifier 인스턴스를 생성한다. null이면 인증서 체인 검증을 건너뛴다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| trustedRootCerts | List&lt;X509Certificate&gt; | 신뢰 루트 인증서 목록 | O | null이면 체인 검증 skip |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocVerifier | MDocVerifier 인스턴스 | M | 생성자 |

### 함수 선언부
```java
public MDocVerifier(List<X509Certificate> trustedRootCerts)
```

### 사용 예시
```java
List<X509Certificate> trustedRoots = List.of(caCert);
MDocVerifier verifier = new MDocVerifier(trustedRoots);
```

<br>

### 3.3. verifyWithX5c (기본 검증)

### 클래스명
`MDocVerifier`

### 함수명
`verifyWithX5c`

### 함수 설명
`x5chain에서 공개키를 추출하여 IssuerAuth 서명 검증 및 IssuerSignedItem 다이제스트 검증을 수행한다. 인증서 체인 검증은 수행하지 않는다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64) throws MdocException
```

### 사용 예시
```java
String vpToken = "..."; // Base64URL 인코딩된 DeviceResponse
MDocVerifier.MDocClaimsSet result = MDocVerifier.verifyWithX5c(vpToken);

String familyName = result.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
```

<br>

### 3.4. verifyWithX5c (TrustedRoot 검증)

### 클래스명
`MDocVerifier`

### 함수명
`verifyWithX5c`

### 함수 설명
`신뢰 루트 인증서를 포함하여 전체 인증서 체인 검증, IssuerAuth 서명 검증, IssuerSignedItem 다이제스트 검증을 수행한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| trustedRootCerts | List&lt;X509Certificate&gt; | 신뢰 루트 인증서 목록 | M | PKIX 인증서 체인 검증에 사용 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64, List<X509Certificate> trustedRootCerts) throws MdocException
```

### 사용 예시
```java
String vpToken = "...";
List<X509Certificate> trustedRoots = List.of(caCert);

MDocVerifier.MDocClaimsSet result = MDocVerifier.verifyWithX5c(vpToken, trustedRoots);
```

<br>

### 3.5. verifyWithX5c (DeviceAuth 검증)

### 클래스명
`MDocVerifier`

### 함수명
`verifyWithX5c`

### 함수 설명
`DeviceAuth를 포함하여 검증한다. IssuerAuth 서명 검증, 다이제스트 검증, DeviceSignature 검증을 수행한다. 인증서 체인 검증은 수행하지 않는다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| clientId | String | Verifier의 클라이언트 ID | M | SessionTranscript 재구성에 사용 |
| nonce | String | 검증 요청 nonce | M | SessionTranscript 재구성에 사용 |
| responseUri | String | 응답 URI | M | SessionTranscript 재구성에 사용 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String vpToken = "...";
String clientId = "decentralized_identifier:did:omn:verifier";
String nonce = "test-nonce-12345";
String responseUri = "https://omnione.org/verifier/response";

MDocVerifier.MDocClaimsSet result = MDocVerifier.verifyWithX5c(
    vpToken, clientId, nonce, responseUri
);
```

<br>

### 3.6. verifyWithX5c (전체 검증)

### 클래스명
`MDocVerifier`

### 함수명
`verifyWithX5c`

### 함수 설명
`신뢰 루트 인증서와 DeviceAuth를 포함한 전체 검증을 수행한다. 인증서 체인 검증, IssuerAuth 서명 검증, 다이제스트 검증, DeviceSignature 검증을 모두 수행한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| trustedRootCerts | List&lt;X509Certificate&gt; | 신뢰 루트 인증서 목록 | M | PKIX 인증서 체인 검증에 사용 |
| clientId | String | Verifier의 클라이언트 ID | M | SessionTranscript 재구성에 사용 |
| nonce | String | 검증 요청 nonce | M | SessionTranscript 재구성에 사용 |
| responseUri | String | 응답 URI | M | SessionTranscript 재구성에 사용 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public static MDocClaimsSet verifyWithX5c(String mdocBase64, List<X509Certificate> trustedRootCerts, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String vpToken = "...";
List<X509Certificate> trustedRoots = List.of(caCert);

MDocVerifier.MDocClaimsSet result = MDocVerifier.verifyWithX5c(
    vpToken,
    trustedRoots,
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response"
);

// 클레임 접근
Map<String, Object> allClaims = result.getClaims();
String familyName = result.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
Boolean ageOver18 = result.getBooleanClaim("eu.europa.ec.eudi.pid.1", "age_over_18");
```

<br>

### 3.7. requireDeviceAuth

### 클래스명
`MDocVerifier`

### 함수명
`requireDeviceAuth`

### 함수 설명
`DeviceAuth 필수 여부를 설정한다. true로 설정하면 DeviceAuth가 없는 VP Token 검증 시 예외를 발생시킨다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| require | boolean | DeviceAuth 필수 여부 | M | true: 필수, false: 선택 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocVerifier | MDocVerifier 인스턴스 (빌더 패턴) | M | 메서드 체이닝 지원 |

### 함수 선언부
```java
public MDocVerifier requireDeviceAuth(boolean require)
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true);
```

<br>

### 3.8. requireValidityInfo

### 클래스명
`MDocVerifier`

### 함수명
`requireValidityInfo`

### 함수 설명
`ValidityInfo 필수 여부를 설정한다. true로 설정하면 MSO의 validityInfo 검증을 필수로 수행한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| require | boolean | ValidityInfo 필수 여부 | M | true: 필수, false: 선택 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocVerifier | MDocVerifier 인스턴스 (빌더 패턴) | M | 메서드 체이닝 지원 |

### 함수 선언부
```java
public MDocVerifier requireValidityInfo(boolean require)
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true)
    .requireValidityInfo(true);
```

<br>

### 3.9. verify (기본)

### 클래스명
`MDocVerifier`

### 함수명
`verify`

### 함수 설명
`DeviceAuth 없이 mDoc VP Token을 검증한다. IssuerAuth 서명 검증 및 IssuerSignedItem 다이제스트 검증을 수행한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public MDocClaimsSet verify(String mdocBase64) throws MdocException
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots);
MDocVerifier.MDocClaimsSet result = verifier.verify(vpToken);
```

<br>

### 3.10. verify (DeviceAuth 포함)

### 클래스명
`MDocVerifier`

### 함수명
`verify`

### 함수 설명
`DeviceAuth 파라미터를 포함하여 mDoc VP Token을 검증한다. clientId/nonce/responseUri가 null이면 DeviceAuth 검증을 건너뛴다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| clientId | String | Verifier의 클라이언트 ID | O | null이면 DeviceAuth 검증 skip |
| nonce | String | 검증 요청 nonce | O | null이면 DeviceAuth 검증 skip |
| responseUri | String | 응답 URI | O | null이면 DeviceAuth 검증 skip |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public MDocClaimsSet verify(String mdocBase64, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true);

MDocVerifier.MDocClaimsSet result = verifier.verify(
    vpToken,
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response"
);

// 결과 조회
String docType = result.getDocType();
Map<String, Object> claims = result.getClaims();
Set<String> namespaces = result.getNameSpaces();
```

<br>

### 3.11. verify (DeviceAuth, 응답 암호화 키 포함)

### 클래스명
`MDocVerifier`

### 함수명
`verify`

### 함수 설명
`DeviceAuth를 Verifier의 응답 암호화 키에 바인딩하여 mDoc VP Token을 검증한다. verify (DeviceAuth 포함)과 같은 검증을 수행하고, SessionTranscript를 만들 때 OpenID4VPHandoverInfo [client_id, nonce, jwk_thumbprint, response_uri]에 jwkThumbprint를 넣는다. Authorization Response가 암호화된 경우 이 오버로드를 사용한다. Wallet은 thumbprint를 넣어 handover를 계산하므로, 누락하면 DeviceAuth 검증이 실패한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| clientId | String | Verifier의 클라이언트 ID | O | null이면 DeviceAuth 검증 skip |
| nonce | String | 검증 요청 nonce | O | null이면 DeviceAuth 검증 skip |
| responseUri | String | 응답 URI | O | null이면 DeviceAuth 검증 skip |
| jwkThumbprint | byte[] | Verifier 암호화 공개키의 SHA-256 JWK Thumbprint (RFC 7638) | O | 평문 응답이면 null (verify (DeviceAuth 포함)과 동일) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public MDocClaimsSet verify(String mdocBase64, String clientId, String nonce, String responseUri, byte[] jwkThumbprint) throws MdocException
```

### 사용 예시
```java
// 요청에 담아 보낸 암호화 공개키의 SHA-256 JWK Thumbprint (RFC 7638)
byte[] jwkThumbprint = ...;

MDocVerifier verifier = new MDocVerifier(trustedRoots)
    .requireDeviceAuth(true);

MDocVerifier.MDocClaimsSet result = verifier.verify(
    vpToken,
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response",
    jwkThumbprint
);
```

<br>

### 3.12. verifyWithIssuerPublicKey (DID 기반 검증)

### 클래스명
`MDocVerifier`

### 함수명
`verifyWithIssuerPublicKey`

### 함수 설명
`호출자가 전달한 Issuer 공개키로 DID 기반(kid 방식) mso_mdoc을 검증한다. x5chain이 필요 없다. IssuerAuth COSE_Sign1 서명과 IssuerSignedItem digest를 검증한다. 인증서 체인 검증과 DeviceAuth 검증은 하지 않으므로 Holder 바인딩은 verifyDeviceAuthOnly로 따로 검증한다. Issuer 공개키는 보통 extractIssuerKid로 얻은 kid의 DID Document에서 조회한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| issuerPublicKeyBase64 | String | Issuer EC P-256 공개키 point | M | Base64 또는 Base64URL, 압축/비압축 모두 가능 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 검증된 클레임 셋 | M | 네임스페이스 기반 클레임 접근 |

### 함수 선언부
```java
public MDocClaimsSet verifyWithIssuerPublicKey(String mdocBase64, String issuerPublicKeyBase64) throws MdocException
```

### 사용 예시
```java
String kid = MDocParser.extractIssuerKid(vpToken); // 예: did:omn:issuer?versionId=1#assert
String issuerPublicKey = ...; // Issuer DID Document에서 kid가 가리키는 공개키 조회

MDocVerifier verifier = new MDocVerifier();
MDocVerifier.MDocClaimsSet result = verifier.verifyWithIssuerPublicKey(vpToken, issuerPublicKey);

verifier.verifyDeviceAuthOnly(vpToken, clientId, nonce, responseUri);
```

<br>

### 3.13. verifyDeviceAuthOnly (기본)

### 클래스명
`MDocVerifier`

### 함수명
`verifyDeviceAuthOnly`

### 함수 설명
`x5chain 없이 mDoc DeviceResponse의 DeviceAuth(Holder 바인딩)만 검증한다. MSO의 deviceKey로 OID4VP SessionTranscript에 대한 DeviceAuth 서명을 검증한다. verify는 x5chain을 요구하므로, DID 기반 mso_mdoc에서는 verifyWithIssuerPublicKey와 함께 이 함수를 사용한다. 호출하면 해당 인스턴스의 requireDeviceAuth가 켜지므로 deviceSigned, deviceAuth, deviceSignature가 없으면 오류가 난다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| clientId | String | Verifier의 클라이언트 ID | M | SessionTranscript 입력값 |
| nonce | String | 검증 요청 nonce | M | SessionTranscript 입력값 |
| responseUri | String | 응답 URI | M | SessionTranscript 입력값 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| void | - | - | DeviceAuth 검증 실패 시 MdocException 발생 |

### 함수 선언부
```java
public void verifyDeviceAuthOnly(String mdocBase64, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier();
verifier.verifyDeviceAuthOnly(
    vpToken,
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://omnione.org/verifier/response"
);
```

<br>

### 3.14. verifyDeviceAuthOnly (응답 암호화 키 포함)

### 클래스명
`MDocVerifier`

### 함수명
`verifyDeviceAuthOnly`

### 함수 설명
`verifyDeviceAuthOnly (기본)과 같으며, jwkThumbprint로 SessionTranscript를 Verifier의 응답 암호화 키에 바인딩한다. Authorization Response가 암호화된 경우 이 오버로드를 사용한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |
| clientId | String | Verifier의 클라이언트 ID | M | SessionTranscript 입력값 |
| nonce | String | 검증 요청 nonce | M | SessionTranscript 입력값 |
| responseUri | String | 응답 URI | M | SessionTranscript 입력값 |
| jwkThumbprint | byte[] | Verifier 암호화 공개키의 SHA-256 JWK Thumbprint (RFC 7638) | O | 평문 응답이면 null |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| void | - | - | DeviceAuth 검증 실패 시 MdocException 발생 |

### 함수 선언부
```java
public void verifyDeviceAuthOnly(String mdocBase64, String clientId, String nonce, String responseUri, byte[] jwkThumbprint) throws MdocException
```

### 사용 예시
```java
MDocVerifier verifier = new MDocVerifier();
verifier.verifyDeviceAuthOnly(vpToken, clientId, nonce, responseUri, jwkThumbprint);
```

<br>

## 4. MDocParser

MDocParser 클래스는 mDoc CBOR 구조를 파싱하기 위한 유틸리티 클래스이다. DeviceResponse, IssuerAuth, MSO, DeviceKey 등의 CBOR 구조를 추출하고 Java 객체로 변환한다.

### 4.1. decodeBase64

### 클래스명
`MDocParser`

### 함수명
`decodeBase64`

### 함수 설명
`Base64URL 또는 Base64 인코딩된 문자열을 바이트 배열로 디코딩한다. Base64URL 디코딩을 먼저 시도하고, 실패하면 Base64 디코딩을 시도한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| input | String | Base64URL 또는 Base64 인코딩된 문자열 | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| byte[] | 디코딩된 바이트 배열 | O | 실패 시 null 반환 |

### 함수 선언부
```java
public static byte[] decodeBase64(String input)
```

### 사용 예시
```java
byte[] decoded = MDocParser.decodeBase64("base64url-encoded-string");
if (decoded != null) {
    CBORObject cbor = CBORObject.DecodeFromBytes(decoded);
}
```

<br>

### 4.2. decodeDeviceResponse

### 클래스명
`MDocParser`

### 함수명
`decodeDeviceResponse`

### 함수 설명
`Base64 인코딩된 문자열을 DeviceResponse CBOR 객체로 디코딩한다. Tag 24 래핑을 자동으로 처리한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| CBORObject | DeviceResponse CBOR 객체 | M | - |

### 함수 선언부
```java
public static CBORObject decodeDeviceResponse(String mdocBase64) throws MdocException
```

### 사용 예시
```java
CBORObject deviceResponse = MDocParser.decodeDeviceResponse(vpToken);
CBORObject documents = deviceResponse.get("documents");
```

<br>

### 4.3. extractFirstDocument

### 클래스명
`MDocParser`

### 함수명
`extractFirstDocument`

### 함수 설명
`DeviceResponse에서 첫 번째 Document CBOR 객체를 추출한다. documents 배열이 비어있으면 예외를 발생시킨다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| CBORObject | 첫 번째 Document CBOR 객체 | M | docType, issuerSigned, deviceSigned 포함 |

### 함수 선언부
```java
public static CBORObject extractFirstDocument(String mdocBase64) throws MdocException
```

### 사용 예시
```java
CBORObject document = MDocParser.extractFirstDocument(vpToken);
String docType = document.get("docType").AsString();
```

<br>

### 4.4. extractIssuerAuth

> **내부 API:** 4.4, 4.6, 4.7, 4.8절은 Verifier가 사용하는 package-private helper입니다. `org.omnione.did.mdoc.core.oid4vp` 패키지 외부 애플리케이션에서는 직접 호출할 수 없습니다.

### 클래스명
`MDocParser`

### 함수명
`extractIssuerAuth`

### 함수 설명
`DeviceResponse에서 첫 번째 Document의 IssuerAuth(COSE_Sign1) CBOR 객체를 추출한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 인코딩된 DeviceResponse | M | VP Token |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| CBORObject | IssuerAuth COSE_Sign1 CBOR 객체 | M | [protectedHeader, unprotectedHeader, payload, signature] |

### 함수 선언부
```java
static CBORObject extractIssuerAuth(String mdocBase64) throws MdocException
```

### 사용 예시
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
// issuerAuth[0]: protected header bytes
// issuerAuth[1]: unprotected header (x5chain 포함)
// issuerAuth[2]: payload (MSO)
// issuerAuth[3]: signature
```

<br>

### 4.5. extractX5Chain

### 클래스명
`MDocParser`

### 함수명
`extractX5Chain`

### 함수 설명
`COSE_Sign1에서 x5chain(label 33) 인증서 바이트 목록을 추출한다. unprotected header를 먼저 확인하고, 없으면 protected header에서 추출한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| coseSign1 | CBORObject | COSE_Sign1 CBOR 객체 | M | IssuerAuth |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| List&lt;byte[]&gt; | X.509 인증서 바이트 목록 | O | null 반환 가능 |

### 함수 선언부
```java
public static List<byte[]> extractX5Chain(CBORObject coseSign1)
```

### 사용 예시
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
List<byte[]> x5chain = MDocParser.extractX5Chain(issuerAuth);

if (x5chain != null && !x5chain.isEmpty()) {
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    X509Certificate cert = (X509Certificate) cf.generateCertificate(
        new ByteArrayInputStream(x5chain.get(0))
    );
}
```

<br>

### 4.6. extractMSO

### 클래스명
`MDocParser`

### 함수명
`extractMSO`

### 함수 설명
`IssuerAuth의 payload에서 MSO(Mobile Security Object) CBOR 객체를 추출한다. Tag 24 래핑을 자동으로 처리한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerAuth | CBORObject | IssuerAuth COSE_Sign1 CBOR 객체 | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| CBORObject | MSO CBOR 객체 | M | version, digestAlgorithm, docType, valueDigests, deviceKeyInfo, validityInfo 포함 |

### 함수 선언부
```java
static CBORObject extractMSO(CBORObject issuerAuth) throws MdocException
```

### 사용 예시
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
CBORObject mso = MDocParser.extractMSO(issuerAuth);

String docType = mso.get("docType").AsString();
String digestAlgorithm = mso.get("digestAlgorithm").AsString();
```

<br>

### 4.7. extractDeviceKey

### 클래스명
`MDocParser`

### 함수명
`extractDeviceKey`

### 함수 설명
`MSO에서 deviceKeyInfo의 deviceKey(COSE_Key) CBOR 객체를 추출한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mso | CBORObject | MSO CBOR 객체 | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| CBORObject | DeviceKey COSE_Key CBOR 객체 | O | deviceKeyInfo가 없으면 null |

### 함수 선언부
```java
static CBORObject extractDeviceKey(CBORObject mso)
```

### 사용 예시
```java
CBORObject issuerAuth = MDocParser.extractIssuerAuth(vpToken);
CBORObject mso = MDocParser.extractMSO(issuerAuth);
CBORObject deviceKey = MDocParser.extractDeviceKey(mso);

if (deviceKey != null) {
    int kty = deviceKey.get(CBORObject.FromObject(1)).AsInt32Value(); // EC2 = 2
    byte[] x = deviceKey.get(CBORObject.FromObject(-2)).GetByteString();
    byte[] y = deviceKey.get(CBORObject.FromObject(-3)).GetByteString();
}
```

<br>

### 4.8. cborToJavaObject

### 클래스명
`MDocParser`

### 함수명
`cborToJavaObject`

### 함수 설명
`CBOR 객체를 Java 객체로 변환한다. Tagged value는 untag 후 변환한다. TextString, Integer, Boolean, ByteString, FloatingPoint, Array, Map 타입을 지원한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| cbor | CBORObject | 변환할 CBOR 객체 | M | null이면 null 반환 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| Object | 변환된 Java 객체 | O | String, Integer, Long, Boolean, byte[], Double, List, Map 등 |

### 함수 선언부
```java
static Object cborToJavaObject(CBORObject cbor)
```

### 사용 예시
```java
CBORObject cborValue = ...; // CBOR element value
Object javaValue = MDocParser.cborToJavaObject(cborValue);

if (javaValue instanceof String) {
    System.out.println("String value: " + javaValue);
} else if (javaValue instanceof Integer) {
    System.out.println("Integer value: " + javaValue);
} else if (javaValue instanceof Boolean) {
    System.out.println("Boolean value: " + javaValue);
}
```

<br>

### 4.9. isDeviceResponse

Decode된 CBOR byte가 DeviceResponse Wrapper인지 확인합니다.

```java
public static boolean isDeviceResponse(byte[] decoded)
```

### 4.10. extractDeviceKeyBytes

mDoc 또는 DeviceResponse의 MSO에서 Encode된 Device Public Key를 추출합니다.

```java
public static byte[] extractDeviceKeyBytes(String mdocBase64) throws MdocException
```

### 4.11. extractIssuerKid

### 클래스명
`MDocParser`

### 함수명
`extractIssuerKid`

### 함수 설명
`DID 기반 mso_mdoc의 IssuerAuth COSE_Sign1에서 Issuer kid(COSE 헤더 label 4)를 추출한다. unprotected 헤더를 먼저 확인하고 없으면 protected 헤더를 확인한다. unprotected 헤더의 kid는 서명 범위에 포함되지 않으므로 Issuer 공개키 조회에만 사용하고, 서명은 verifyWithIssuerPublicKey로 검증한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 또는 Base64 인코딩된 DeviceResponse | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Issuer kid (예: did:omn:issuer?versionId=1#assert) | O | 없거나 파싱할 수 없으면 null |

### 함수 선언부
```java
public static String extractIssuerKid(String mdocBase64)
```

### 사용 예시
```java
String kid = MDocParser.extractIssuerKid(vpToken);
if (kid != null) {
    // DID 기반 mso_mdoc: DID Document에서 Issuer 공개키를 조회한 뒤 verifyWithIssuerPublicKey 호출
}
```

## 5. IssuerSignedItemFilter

IssuerSignedItemFilter 클래스는 mDoc nameSpaces에서 요청된 클레임만 필터링하기 위한 유틸리티 클래스이다.

### 5.1. filterNameSpaces

### 클래스명
`IssuerSignedItemFilter`

### 함수명
`filterNameSpaces`

### 함수 설명
`요청된 클레임 기준으로 nameSpaces를 필터링한다. requestedClaims가 null이거나 비어있으면 전체 nameSpaces를 반환한다. 빈 Set이면 해당 네임스페이스의 전체 클레임을 포함한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| nameSpaces | CBORObject | 원본 nameSpaces CBOR 맵 | M | IssuerSigned의 nameSpaces |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | null이면 전체 반환, 빈 Set이면 네임스페이스 전체 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| CBORObject | 필터링된 nameSpaces CBOR 맵 | M | 요청된 클레임만 포함 |

### 함수 선언부
```java
public static CBORObject filterNameSpaces(CBORObject nameSpaces, Map<String, Set<String>> requestedClaims)
```

### 사용 예시
```java
CBORObject nameSpaces = ...; // 원본 nameSpaces

// 특정 클레임만 필터링
Map<String, Set<String>> requestedClaims = Map.of(
    "eu.europa.ec.eudi.pid.1",
    Set.of("family_name", "age_over_18")
);

CBORObject filtered = IssuerSignedItemFilter.filterNameSpaces(nameSpaces, requestedClaims);

// 네임스페이스 전체 포함
Map<String, Set<String>> allClaims = Map.of(
    "eu.europa.ec.eudi.pid.1",
    Set.of()  // 빈 Set = 전체 포함
);

CBORObject allFiltered = IssuerSignedItemFilter.filterNameSpaces(nameSpaces, allClaims);
```

<br>

## 인터페이스 목록

### CompactSigner

`CompactSigner`는 월렛/HSM 기반 서명을 위한 함수형 인터페이스이다.

| 패키지 | 인터페이스명 |
|--------|-------------|
| org.omnione.did.mdoc.core.oid4vci | CompactSigner |

```java
@FunctionalInterface
public interface CompactSigner {
    byte[] sign(String keyId, byte[] hash) throws MdocException;
}
```

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| keyId | String | 서명에 사용할 키 식별자 | M | 월렛 내 키 ID |
| hash | byte[] | 서명할 해시 데이터 | M | SHA-256 해시 |

| 반환 타입 | Description |
|-----------|-------------|
| byte[] | 서명 바이트 배열 |

<br>

## 데이터 모델

### IssuerSignedDocument

`IssuerSignedDocument`는 태그된 MSO 바이트 및 IssuerSignedItem 목록을 담는 데이터 모델이다.

| 패키지 | 클래스명 |
|--------|----------|
| org.omnione.did.mdoc.datamodel | IssuerSignedDocument |

| 필드명 | 타입 | Description | **비고** |
|--------|------|-------------|----------|
| taggedMsoBytes | byte[] | Tag 24로 래핑된 MSO CBOR 바이트 | COSE Sign1 payload로 사용 |
| issuerSignedItems | List&lt;CBORObject&gt; | Tag 24로 래핑된 IssuerSignedItem 목록 | nameSpaces에 포함 |

```java
public class IssuerSignedDocument {
    private byte[] taggedMsoBytes;
    private List<CBORObject> issuerSignedItems;

    public IssuerSignedDocument(byte[] taggedMsoBytes, List<CBORObject> issuerSignedItems) {
        this.taggedMsoBytes = taggedMsoBytes;
        this.issuerSignedItems = issuerSignedItems;
    }
}
```

<br>

### DeviceSignedDocument

`DeviceSignedDocument`는 DeviceResponse 내 Document를 표현하는 데이터 모델로, docType, issuerSigned, deviceSigned를 포함한다.

| 패키지 | 클래스명 |
|--------|----------|
| org.omnione.did.mdoc.datamodel | DeviceSignedDocument |

| 필드명 | 타입 | Description | **비고** |
|--------|------|-------------|----------|
| docType | String | 문서 타입 식별자 | 예: MdocConstants.DocType.EUDI_PID_1 |
| issuerSigned | CBORObject | 필터링된 nameSpaces와 issuerAuth를 포함하는 IssuerSigned CBOR | - |
| deviceSigned | CBORObject | deviceNameSpaces와 선택적 deviceAuth를 포함하는 DeviceSigned CBOR | - |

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

<br>

### MDocClaimsSet

`MDocClaimsSet`는 검증 결과 클레임 셋으로 네임스페이스 기반 접근을 지원한다. `MDocVerifier`의 내부 클래스이다.

| 패키지 | 클래스명 |
|--------|----------|
| org.omnione.did.mdoc.core.oid4vp.MDocVerifier | MDocClaimsSet |

| 메서드명 | 반환 타입 | Description |
|----------|-----------|-------------|
| getDocType() | String | 문서 유형 (예: "eu.europa.ec.eudi.pid.1") |
| getClaims() | Map&lt;String, Object&gt; | 전체 네임스페이스 클레임을 flat으로 합친 맵 |
| getNameSpaceClaims(String nameSpace) | Map&lt;String, Object&gt; | 특정 네임스페이스의 클레임 맵 |
| getNameSpaces() | Set&lt;String&gt; | 네임스페이스 목록 |
| getElementIdentifiers(String nameSpace) | Set&lt;String&gt; | 특정 네임스페이스의 elementIdentifier 목록 |
| getClaim(String nameSpace, String elementIdentifier) | Object | 특정 클레임 값 |
| getStringClaim(String nameSpace, String elementIdentifier) | String | 문자열 클레임 값 |
| getLongClaim(String nameSpace, String elementIdentifier) | Long | Long 클레임 값 |
| getBooleanClaim(String nameSpace, String elementIdentifier) | Boolean | Boolean 클레임 값 |
| hasClaim(String nameSpace, String elementIdentifier) | boolean | 클레임 존재 여부 |

```java
MDocClaimsSet result = MDocVerifier.verifyWithX5c(vpToken, trustedRoots);

// 문서 유형
String docType = result.getDocType();

// 전체 클레임
Map<String, Object> allClaims = result.getClaims();

// 네임스페이스별 클레임
Map<String, Object> pidClaims = result.getNameSpaceClaims("eu.europa.ec.eudi.pid.1");

// 개별 클레임 접근
String familyName = result.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
Boolean ageOver18 = result.getBooleanClaim("eu.europa.ec.eudi.pid.1", "age_over_18");

// 클레임 존재 여부
boolean hasName = result.hasClaim("eu.europa.ec.eudi.pid.1", "family_name");
```
