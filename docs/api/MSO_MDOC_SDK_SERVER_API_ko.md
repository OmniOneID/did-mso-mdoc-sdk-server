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
| 일자 | 2026-11-09 |
| 버전 | v3.0.0 |

| 버전 | 일자 | 변경 내용 |
|------|------|-----------|
| v3.0.0 | 2026-03-03 | 초안 작성 |
| v3.0.0 | 2026-06-19 | DID 기반 IssuerAuth API 추가 및 Parser 접근 수준 동기화 |
| v3.0.0 | 2026-10-27 | DID 기반 검증 API 및 암호화 응답용 JWK Thumbprint 바인딩 추가 |
| v3.0.0 | 2026-11-09 | 공개 API 전체 문서화, 시그니처 정정 |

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
  - [1.15. verifySignature (사용 중단)](#115-verifysignature-사용-중단)
  - [1.16. validateElement](#116-validateelement)
- [2. OID4VPHandler](#2-oid4vphandler)
  - [2.1. createVPToken (docType 자동 결정)](#21-createvptoken-doctype-자동-결정)
  - [2.2. createVPToken (docType 자동 결정, Selective Disclosure)](#22-createvptoken-doctype-자동-결정-selective-disclosure)
  - [2.3. createVPToken (docType 자동 결정, DeviceAuth)](#23-createvptoken-doctype-자동-결정-deviceauth)
  - [2.4. createVPToken (docType 자동 결정, Selective + DeviceAuth)](#24-createvptoken-doctype-자동-결정-selective--deviceauth)
  - [2.5. createVPToken (docType 지정)](#25-createvptoken-doctype-지정)
  - [2.6. createVPToken (docType 지정, Selective Disclosure)](#26-createvptoken-doctype-지정-selective-disclosure)
  - [2.7. createVPToken (docType 지정, DeviceAuth)](#27-createvptoken-doctype-지정-deviceauth)
  - [2.8. createVPToken (docType 지정, Selective + DeviceAuth)](#28-createvptoken-doctype-지정-selective--deviceauth)
  - [2.9. createVPTokenWithDcqlId (docType 자동 결정, 사용 중단)](#29-createvptokenwithdcqlid-doctype-자동-결정-사용-중단)
  - [2.10. createVPTokenWithDcqlId (docType 지정, 사용 중단)](#210-createvptokenwithdcqlid-doctype-지정-사용-중단)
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
  - [CompactSigner](#compactsigner)
- [데이터 모델](#데이터-모델)
  - [IssuerSignedDocument](#issuersigneddocument)
  - [DeviceSignedDocument](#devicesigneddocument)
  - [MDocClaimsSet](#mdocclaimsset)
- [보조 유틸리티](#보조-유틸리티)
  - [KeyUtil](#keyutil)
  - [CoseSignatureUtils](#cosesignatureutils)

<br>

## 1. OID4VCIssuer

OID4VCIssuer 클래스는 mso-MDOC(Mobile Security Object for Mobile Document) 발급을 위한 클래스이다. OID4VCI(OpenID for Verifiable Credential Issuance) 프로토콜에 따라 발급자가 ISO/IEC 18013-5 기반의 mDoc 크레덴셜을 생성할 수 있다.

### 1.1. OID4VCIssuer (Constructor - PrivateKey, KID)

### 클래스명
`OID4VCIssuer`

### 함수명
`OID4VCIssuer`

### 함수 설명
`발급자의 개인키와 KID(Key Identifier)로 OID4VCIssuer 인스턴스를 생성한다. PrivateKey 발급 함수(1.6, 1.8)와 함께 사용한다. KID는 형식만 확인한다. 이 인스턴스가 만드는 IssuerAuth에는 x5chain도 kid도 들어가지 않으므로 검증자는 Issuer 공개키를 다른 방법으로 확보해야 한다(3.12 참조).`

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
`발급자의 개인키와 X.509 인증서 체인으로 OID4VCIssuer 인스턴스를 생성한다. COSE Sign1의 unprotected header에 x5chain을 포함시킨다. PrivateKey 발급 함수(1.6, 1.8)와 함께 사용한다. issuer 값은 확인만 하고 Credential에 기록하지 않는다.`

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
`CompactSigner(월렛 기반 서명)와 KID로 OID4VCIssuer 인스턴스를 생성한다. Server Wallet 등 외부 서명 모듈을 사용할 때 활용한다. issuerKid의 '#' 뒤 fragment를 CompactSigner에 키 ID로 전달하고, issuerKid 자체는 COSE kid 헤더에 기록한다. DID 기반 발급 함수(1.9, 1.10)와 함께 사용한다. 인증서 체인이 없으므로 X.509 기반 발급 함수(1.5, 1.7)는 이 인스턴스에서 실패한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| compactSigner | CompactSigner | 외부 서명 함수형 인터페이스 | M | sign(keyId, hash) 구현 |
| issuerKid | String | 발급자의 Key Identifier | M | DID URL 형식 (예: "did:omn:issuer#assert"), 비어 있지 않은 '#' fragment 필수 |
| keyAlgorithm | String | 키 알고리즘명 | M | 예: "Secp256r1". 비어 있으면 안 되며 IssuerAuth는 항상 ES256(COSE alg -7) 사용 |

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
`CompactSigner와 X.509 인증서 체인으로 OID4VCIssuer 인스턴스를 생성한다. 월렛 기반 서명과 인증서 체인 검증을 동시에 지원한다. 체인은 x5chain 헤더에 기록하고, 리프 인증서로 Signer 출력을 정규화한다. X.509 기반 발급 함수(1.5, 1.7)와 함께 사용한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| compactSigner | CompactSigner | 외부 서명 함수형 인터페이스 | M | sign(keyId, hash) 구현 |
| issuerKid | String | 발급자의 Key Identifier | M | DID URL 형식. 비어 있지 않은 '#' fragment 필수이며 fragment가 CompactSigner의 keyId가 된다 |
| keyAlgorithm | String | 키 알고리즘명 | M | 예: "Secp256r1". 비어 있으면 안 되며 IssuerAuth는 항상 ES256(COSE alg -7) 사용 |
| issuer | String | 발급자 식별자 | M | DID URL 형식. Credential에 기록되지 않음 |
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
`EC 공개키를 이용하여 mDoc 크레덴셜을 발급한다. CompactSigner와 발급자 X.509 체인으로 서명하며, 홀더의 공개키를 DeviceKeyInfo에 포함시킨다. 인스턴스는 CompactSigner + X.509 생성자(1.4)로 만들어야 하며, 그 밖의 인스턴스는 MdocException이 발생한다. credentialType이 docType과 네임스페이스를 정한다. "eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1.mDL"은 각각 네임스페이스 "eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1"을 사용하고, 그 밖의 값은 docType과 네임스페이스에 그대로 쓰인다. birth_date, expiry_date는 full-date(tag 1004), issue_date는 tdate(tag 0)로 태그된다. MSO 유효 기간은 365일이다. msoExtensions 오버로드는 서명된 MSO 필드를 추가한다(1.14 참조).`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1.mDL" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderPublicKey | PublicKey | 홀더의 EC 공개키 | M | DeviceKeyInfo에 포함, ECPublicKey여야 함 |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당, null 불가 (1.14 참조) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, Map<String, Object> msoExtensions) throws Exception
```

### 사용 예시
```java
OID4VCIssuer issuer = new OID4VCIssuer(signer, issuerKid, "Secp256r1", "did:omn:issuer", x5cChain);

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
`EC 공개키를 이용하여 mDoc 크레덴셜을 발급한다. 직접 PrivateKey를 사용하여 COSE Sign1 서명을 수행한다. 인스턴스는 PrivateKey 생성자(1.1 또는 1.2)로 만들어야 한다. boolean 파라미터는 이 오버로드를 고르는 용도이며 값은 사용하지 않는다. x5chain은 인스턴스에 인증서 체인이 있을 때(1.2)만 기록된다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderPublicKey | PublicKey | 홀더의 EC 공개키 | M | DeviceKeyInfo에 포함, ECPublicKey여야 함 |
| isPrivateKey | boolean | PrivateKey 사용 플래그 | M | 값은 사용하지 않음 |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당, null 불가 (1.14 참조) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, boolean isPrivateKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, boolean isPrivateKey, Map<String, Object> msoExtensions) throws Exception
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
`JWK 형식의 홀더 키를 이용하여 mDoc 크레덴셜을 발급한다. CompactSigner와 발급자 X.509 체인으로 서명하며, 인스턴스는 CompactSigner + X.509 생성자(1.4)로 만들어야 한다. JWK에는 "kty" = "EC"와 Base64URL "x", "y"가 있어야 하며, "crv"는 P-256(기본값), P-384, P-521을 쓸 수 있다. JWK는 COSE deviceKey로 변환되어 MSO deviceKeyInfo에 들어간다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderJwk | Map&lt;String, Object&gt; | 홀더의 JWK 맵 | M | kty는 "EC", x와 y 필수 |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당, null 불가 (1.14 참조) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, Map<String, Object> msoExtensions) throws Exception
```

### 사용 예시
```java
OID4VCIssuer issuer = new OID4VCIssuer(signer, issuerKid, "Secp256r1", "did:omn:issuer", x5cChain);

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
`JWK 형식의 홀더 키를 이용하여 mDoc 크레덴셜을 발급한다. 직접 PrivateKey를 사용하여 COSE Sign1 서명을 수행한다. 인스턴스는 PrivateKey 생성자(1.1 또는 1.2)로 만들어야 한다. boolean 파라미터는 이 오버로드를 고르는 용도이며 값은 사용하지 않는다. JWK 규칙은 1.7과 같다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 예: "eu.europa.ec.eudi.pid.1" |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderJwk | Map&lt;String, Object&gt; | 홀더의 JWK 맵 | M | kty는 "EC", x와 y 필수 |
| isPrivateKey | boolean | PrivateKey 사용 플래그 | M | 값은 사용하지 않음 |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당, null 불가 (1.14 참조) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | mDoc 크레덴셜 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, boolean isPrivateKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, boolean isPrivateKey, Map<String, Object> msoExtensions) throws Exception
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

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`x5chain 대신 COSE kid 헤더(label 4, 인스턴스의 issuerKid)를 사용하는 IssuerAuth로 mDoc을 발급한다. 인스턴스는 CompactSigner + KID 생성자(1.3)로 만들어야 한다. didPublicKey는 발급자의 DID Verification Method 공개키이며 CompactSigner가 반환한 서명을 정규화하는 데 사용한다(1.11 참조). 홀더의 EC 공개키를 MSO deviceKeyInfo에 포함시킨다. 클레임, 네임스페이스, 유효 기간 처리는 1.5와 같다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | docType과 네임스페이스 매핑은 1.5와 같음 |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderPublicKey | PublicKey | 홀더의 EC 공개키 | M | ECPublicKey여야 함 |
| didPublicKey | String | 발급자 DID 공개키 | M | Base64 또는 Base64URL, P-256 point(압축/비압축) 또는 X.509 SubjectPublicKeyInfo |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당, null 불가 (1.14 참조) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | 패딩 없음 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, String didPublicKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, PublicKey holderPublicKey, String didPublicKey, Map<String, Object> msoExtensions) throws Exception
```

### 사용 예시
```java
CompactSigner signer = (keyId, hash) -> walletManager.generateCompactSignatureFromHash(keyId, hash);
OID4VCIssuer issuer = new OID4VCIssuer(signer, "did:omn:issuer?versionId=1#assert", "Secp256r1");

String issuerDidPublicKey = ...; // DID Document의 발급자 공개키
PublicKey holderPublicKey = holderKeyPair.getPublic();

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderPublicKey, issuerDidPublicKey);
```

<br>

### 1.10. issueCredential (JWK, DID Public Key)

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`1.9와 같은 DID 기반 IssuerAuth 발급 흐름에서 Holder JWK를 DeviceKeyInfo 입력으로 사용한다. 인스턴스는 생성자 1.3으로 만들어야 한다. JWK 규칙은 1.7과 같다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | docType과 네임스페이스 매핑은 1.5와 같음 |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| holderJwk | Map&lt;String, Object&gt; | 홀더의 JWK 맵 | M | kty는 "EC", x와 y 필수 |
| didPublicKey | String | 발급자 DID 공개키 | M | Base64 또는 Base64URL, P-256 point(압축/비압축) 또는 X.509 SubjectPublicKeyInfo |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당, null 불가 (1.14 참조) |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | 패딩 없음 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, String didPublicKey) throws Exception
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, Map<String, Object> holderJwk, String didPublicKey, Map<String, Object> msoExtensions) throws Exception
```

### 사용 예시
```java
OID4VCIssuer issuer = new OID4VCIssuer(signer, "did:omn:issuer?versionId=1#assert", "Secp256r1");

Map<String, Object> holderJwk = new LinkedHashMap<>();
holderJwk.put("kty", "EC");
holderJwk.put("crv", "P-256");
holderJwk.put("x", "base64url-encoded-x-coordinate");
holderJwk.put("y", "base64url-encoded-y-coordinate");

String issuerSignedBase64 = issuer.issueCredential("eu.europa.ec.eudi.pid.1", claims, holderJwk, issuerDidPublicKey);
```

<br>

### 1.11. DID Signature 보정

### 클래스명
`OID4VCIssuer`

### 함수명
`refineSignatureAdvanced`

### 함수 설명
`CompactSigner 서명을 발급자 DID 공개키로 후보를 검증해 가며 IEEE P1363 raw R||S(64바이트)로 변환하는 static 함수이다. 64바이트 입력은 그대로 반환하되, R과 S를 바꾼 형태만 검증되면 바꾼 값을 반환한다. 65바이트 입력은 마지막 바이트 또는 첫 바이트(recovery ID)를 뺀 값을 R/S 두 순서로 시도한다. 65바이트를 넘는 입력은 0x30으로 시작하면 DER에서 변환하고, 아니면 Base64 또는 Base64URL 텍스트로 디코딩해 다시 보정한다. 어떤 후보도 검증되지 않으면 오류 없이 64바이트 형태(또는 입력 그대로)를 반환하므로, 결과가 서명의 유효성을 보장하지는 않는다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| sig | byte[] | CompactSigner가 반환한 서명 | M | null이면 MdocException |
| tbsHash | byte[] | 서명한 SHA-256 해시 | M | null이면 MdocException |
| publicKey | String | 발급자 DID 공개키 | M | Base64 또는 Base64URL, P-256 point 또는 X.509 SubjectPublicKeyInfo. 잘못된 인코딩이면 IllegalArgumentException |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| byte[] | raw R‖S 형식 서명 | M | 적용할 규칙이 없으면 입력 그대로 반환 |

### 함수 선언부
```java
public static byte[] refineSignatureAdvanced(byte[] sig, byte[] tbsHash, String publicKey) throws Exception
```

### 사용 예시
```java
byte[] signerOutput = signer.sign(keyId, tbsHash);
byte[] rawSignature = OID4VCIssuer.refineSignatureAdvanced(signerOutput, tbsHash, issuerDidPublicKey);
```

<br>

### 1.12. Low-level generateMdoc Overload

### 클래스명
`OID4VCIssuer`

### 함수명
`generateMdoc`

### 함수 설명
`이미 인코딩된 DeviceKeyInfo CBOR 맵({"deviceKey": COSE_Key})과 명시적인 서명 입력값을 받아, 인스턴스 설정 대신 그 값으로 발급하는 저수준 API이다. 오버로드에 따라 서명 방식이 정해진다. CompactSigner와 List<String> issuerX5cChain은 x5chain을 기록하고 리프 인증서로 서명을 정규화한다(issuerKid는 사용하지 않음). CompactSigner와 String didPublicKey는 issuerKid를 COSE kid 헤더에 기록하고 didPublicKey로 정규화한다. PrivateKey는 직접 서명하며 issuerX5cChain이 비어 있지 않을 때만 x5chain을 기록한다. keyId는 CompactSigner에 전달하는 키 ID이다. msoExtensions가 있는 오버로드는 서명된 MSO 필드를 추가한다(1.14 참조).`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| claims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | elementIdentifier: elementValue |
| deviceKeyInfo | CBORObject | "deviceKey"를 담은 DeviceKeyInfo CBOR 맵 | M | null 불가 |
| compactSigner | CompactSigner | 월렛/HSM Signer | M | CompactSigner 오버로드에만 해당 |
| issuerKid | String | 발급자 DID URL | M | DID 오버로드에서는 kid로 기록, X.509 오버로드에서는 사용하지 않음 |
| issuerX5cChain | List&lt;String&gt; | 발급자 X.509 체인 (Base64 DER, 리프 먼저) | M | CompactSigner X.509 오버로드에서는 필수, PrivateKey 오버로드에서는 null이나 빈 목록 가능 |
| didPublicKey | String | 발급자 DID 공개키 | M | DID 오버로드에만 해당 |
| issuerPrivateKey | PrivateKey | 발급자 EC 개인키 | M | PrivateKey 오버로드에만 해당 |
| credentialType | String | 문서 유형 (docType) | M | docType과 네임스페이스 매핑은 1.5와 같음 |
| keyId | String | CompactSigner에 전달하는 키 ID | M | CompactSigner 오버로드에만 해당 |
| msoExtensions | Map&lt;String, Object&gt; | MSO 추가 필드 | O | 이 파라미터가 있는 오버로드에만 해당 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | Base64URL 인코딩된 IssuerSigned CBOR 문자열 | M | 패딩 없음 |

### 함수 선언부
```java
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain, String credentialType, String keyId) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, List<String> issuerX5cChain, String credentialType, String keyId, Map<String, Object> msoExtensions) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, String didPublicKey, String credentialType, String keyId) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, CompactSigner compactSigner, String issuerKid, String didPublicKey, String credentialType, String keyId, Map<String, Object> msoExtensions) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, PrivateKey issuerPrivateKey, List<String> issuerX5cChain, String credentialType) throws Exception
public String generateMdoc(Map<String, Object> claims, CBORObject deviceKeyInfo, PrivateKey issuerPrivateKey, List<String> issuerX5cChain, String credentialType, Map<String, Object> msoExtensions) throws Exception
```

### 사용 예시
```java
CBORObject deviceKeyInfo = CBORObject.NewMap();
deviceKeyInfo.Add("deviceKey", holderCoseKey); // 홀더 키의 COSE_Key CBOR 맵

String issuerSignedBase64 = issuer.generateMdoc(
    claims,
    deviceKeyInfo,
    signer,
    "did:omn:issuer?versionId=1#assert",
    issuerDidPublicKey,
    "eu.europa.ec.eudi.pid.1",
    "assert"
);
```

<br>

### 1.13. Holder X.509 발급 지원 상태

### 클래스명
`OID4VCIssuer`

### 함수명
`issueCredential`

### 함수 설명
`Holder X.509 기반 DeviceKeyInfo를 위해 예약된 오버로드이다. 구현되지 않았으며 항상 MdocException("Holder X5C based issuance is not implemented")을 발생시킨다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| credentialType | String | 문서 유형 (docType) | M | 사용하지 않음 |
| subjectClaims | Map&lt;String, Object&gt; | 발급할 클레임 맵 | M | 사용하지 않음 |
| holderX5cChain | List&lt;String&gt; | 홀더 X.509 인증서 체인 | M | 사용하지 않음 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | 반환하지 않음 | - | 항상 MdocException 발생 |

### 함수 선언부
```java
public String issueCredential(String credentialType, Map<String, Object> subjectClaims, List<String> holderX5cChain) throws MdocException
```

### 사용 예시
```java
try {
    issuer.issueCredential("org.iso.18013.5.1.mDL", claims, holderX5cChain);
} catch (MdocException e) {
    // Holder X.509 기반 발급은 지원하지 않으므로 PublicKey 또는 JWK 오버로드를 사용
}
```

<br>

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

### 1.15. verifySignature (사용 중단)

### 클래스명
`OID4VCIssuer`

### 함수명
`verifySignature`

### 함수 설명
`사용 중단(Deprecated)되었으며 바이너리 호환을 위해서만 남아 있다. 발급자 키가 아니라 SDK에 고정된 개발용 공개키로 IssuerAuth COSE_Sign1을 검증하므로 결과는 실제 발급자에 대해 아무것도 보장하지 않는다. COSE 오류가 나면 false를 반환한다. 대신 MDocVerifier API(3장)를 사용한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerAuthBytes | byte[] | 인코딩된 IssuerAuth COSE_Sign1 | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| boolean | 내장 개발용 키로 서명이 검증되면 true | M | COSE 오류 시 false |

### 함수 선언부
```java
@Deprecated
public boolean verifySignature(byte[] issuerAuthBytes)
```

### 사용 예시
```java
// verifySignature는 사용하지 않는다. 대신 MDocVerifier로 검증한다.
MDocVerifier.MDocClaimsSet claimsSet = MDocVerifier.verifyWithX5c(vpToken, trustedRoots);
```

<br>

### 1.16. validateElement

### 클래스명
`MdlDataValidator`

### 함수명
`validateElement`

### 함수 설명
`ISO/IEC 18013-5 mDL 데이터 요소 하나의 타입과 형식을 확인한다. OID4VCIssuer는 이 함수를 호출하지 않으므로 필요하면 발급 전에 직접 호출한다. family_name, given_name, issuing_authority, document_number, administrative_number, birth_place, resident_address/city/state/postal_code는 150자 이하의 Latin-1 문자열이어야 한다. issuing_country, nationality, resident_country는 대문자 두 글자여야 한다. sex는 Integer 0, 1, 2 중 하나여야 한다. eye_colour, hair_colour는 ISO 허용 값 중 하나여야 한다. height, weight, age_in_years, age_birth_year는 0 이상의 Integer여야 한다(Long은 거부). age_over_NN은 Boolean이어야 한다. portrait, signature_usual_mark, biometric_template_face는 byte[]여야 한다. birth_date는 YYYY-MM-DD, issue_date와 expiry_date는 YYYY-MM-DD 또는 YYYY-MM-DDThh:mm:ssZ, portrait_capture_date는 YYYY-MM-DDThh:mm:ssZ여야 한다. family_name_national_character, given_name_national_character는 문자열이면 된다. 그 밖의 식별자는 true를 반환한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| identifier | String | 데이터 요소 식별자 | M | null이면 NullPointerException |
| value | Object | 데이터 요소 값 | M | null이면 false 반환 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| boolean | 값이 유효하거나 확인 대상이 아닌 식별자이면 true | M | - |

### 함수 선언부
```java
public static boolean validateElement(String identifier, Object value)
```

### 사용 예시
```java
if (!MdlDataValidator.validateElement("birth_date", "1990-01-15")) {
    throw new IllegalArgumentException("Invalid birth_date");
}
```

<br>

## 2. OID4VPHandler

OID4VPHandler 클래스는 OID4VP(OpenID for Verifiable Presentation) 프로토콜에 따라 mDoc 크레덴셜의 VP Token을 생성하는 클래스이다. Selective Disclosure 및 DeviceAuth(기기 인증)를 지원한다.

### 2.1. createVPToken (docType 자동 결정)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`모든 클레임을 포함하고 DeviceAuth 없이 VP Token을 생성한다. docType은 IssuerSigned의 첫 번째 네임스페이스에서 자동 결정된다 (EUDI_PID_1 → eu.europa.ec.eudi.pid.1, ISO_18013_5_1 → org.iso.18013.5.1.mDL). 이 두 네임스페이스만 인식하므로 그 밖의 docType은 docType 지정 오버로드(2.5~2.8)를 사용해야 하며, 그렇지 않으면 MdocException이 발생한다. 입력은 Base64URL이어야 하며 '+', '/'가 들어간 표준 Base64는 IllegalArgumentException으로 실패한다.`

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
`요청된 클레임만 포함하여 VP Token을 생성한다. docType은 네임스페이스에서 자동 결정된다. Selective Disclosure를 통해 필요한 elementIdentifier만 선택적으로 제출할 수 있다. 빈 Set이면 해당 네임스페이스 전체를 포함한다. requestedClaims에 없는 네임스페이스는 제외되고, 일치하는 항목이 없는 네임스페이스도 빠진다. null이나 빈 Map이면 전체 클레임을 포함한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | 빈 Set이면 해당 네임스페이스 전체 포함, null이면 전체 클레임 포함 |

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
`전체 클레임과 DeviceAuth를 포함하여 VP Token을 생성한다. docType은 네임스페이스에서 자동 결정된다. OID4VP SessionTranscript 기반의 COSE Sign1 DeviceSignature를 포함한다. Holder 측 SessionTranscript는 항상 jwk_thumbprint = null을 사용하므로 검증자는 평문 응답(jwkThumbprint = null)으로 검증해야 한다. 서명 알고리즘은 키 크기에 따른다(P-256 → ES256, P-384 → ES384, 그보다 크면 ES512). holderPrivateKey, clientId, nonce, responseUri 중 하나라도 null이면 오류 없이 빈 deviceAuth로 토큰을 만든다.`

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
String responseUri = "https://verifier.example.com/response";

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
| clientId | String | Verifier의 클라이언트 ID | O | null이면 오류 없이 DeviceAuth 생략 |
| nonce | String | 검증 요청 nonce | O | null이면 오류 없이 DeviceAuth 생략 |
| responseUri | String | 응답 URI | O | null이면 오류 없이 DeviceAuth 생략 |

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
    "https://verifier.example.com/response"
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
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | 빈 Set이면 해당 네임스페이스 전체 포함, null이면 전체 클레임 포함 |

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
`전체 클레임과 DeviceAuth를 포함하여 VP Token을 생성한다. docType을 명시적으로 지정한다. DeviceAuth는 2.3과 같이 만들며, holderPrivateKey, clientId, nonce, responseUri 중 하나라도 null이면 오류 없이 빈 deviceAuth로 토큰을 만든다.`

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
    "https://verifier.example.com/response"
);
```

<br>

### 2.8. createVPToken (docType 지정, Selective + DeviceAuth)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPToken`

### 함수 설명
`선택적 공개(Selective Disclosure)와 DeviceAuth를 모두 포함하여 VP Token을 생성한다. docType을 명시적으로 지정한다. 모든 createVPToken 오버로드가 최종적으로 위임하는 primary 메서드이다. Base64URL IssuerSigned를 디코딩해 issuerAuth는 그대로 두고 nameSpaces를 IssuerSignedItemFilter(5.1)로 거른 뒤 DeviceResponse {version: "1.0", documents: [{docType, issuerSigned, deviceSigned}], status: 0}을 반환한다. deviceSigned에는 tag 24로 감싼 빈 nameSpaces 맵과 deviceAuth가 들어가며, deviceSignature는 holderPrivateKey, clientId, nonce, responseUri가 모두 있을 때만 포함된다(SessionTranscript는 2.3과 같음). issuerSignedBase64나 docType이 비었거나 issuerAuth가 없으면 MdocException이 발생한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | null이면 전체 클레임 포함 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | O | null이면 DeviceAuth 생략 |
| clientId | String | Verifier의 클라이언트 ID | O | null이면 오류 없이 DeviceAuth 생략 |
| nonce | String | 검증 요청 nonce | O | null이면 오류 없이 DeviceAuth 생략 |
| responseUri | String | 응답 URI | O | null이면 오류 없이 DeviceAuth 생략 |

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
    "https://verifier.example.com/response"
);
```

<br>

### 2.9. createVPTokenWithDcqlId (docType 자동 결정, 사용 중단)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPTokenWithDcqlId`

### 함수 설명
`사용 중단(Deprecated)되었으며 이후 릴리스에서 제거될 예정이다. 2.4의 createVPToken(docType 자동 결정)과 같지만 VP Token을 JSON 문자열 {"<dcqlId>":["<vpToken>"]}로 감싸 반환한다. dcqlId는 JSON 이스케이프 없이 들어가므로 따옴표나 역슬래시를 포함하면 안 된다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | null이면 전체 클레임 포함 |
| dcqlId | String | DCQL credential query 식별자 | M | JSON 키로 사용 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | O | null이면 DeviceAuth 생략 |
| clientId | String | Verifier의 클라이언트 ID | O | null이면 오류 없이 DeviceAuth 생략 |
| nonce | String | 검증 요청 nonce | O | null이면 오류 없이 DeviceAuth 생략 |
| responseUri | String | 응답 URI | O | null이면 오류 없이 DeviceAuth 생략 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | JSON 문자열 {"dcqlId":["vpToken"]} | M | - |

### 함수 선언부
```java
@Deprecated
public static String createVPTokenWithDcqlId(String issuerSignedBase64, Map<String, Set<String>> requestedClaims, String dcqlId, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String vpTokenJson = OID4VPHandler.createVPTokenWithDcqlId(
    issuerSignedBase64,
    requestedClaims,
    "pid_credential",
    holderKeyPair.getPrivate(),
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://verifier.example.com/response"
);
```

<br>

### 2.10. createVPTokenWithDcqlId (docType 지정, 사용 중단)

### 클래스명
`OID4VPHandler`

### 함수명
`createVPTokenWithDcqlId`

### 함수 설명
`사용 중단(Deprecated)되었으며 이후 릴리스에서 제거될 예정이다. 2.8의 createVPToken(docType 지정)과 같지만 VP Token을 JSON 문자열 {"<dcqlId>":["<vpToken>"]}로 감싸 반환한다. dcqlId는 JSON 이스케이프 없이 들어간다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| issuerSignedBase64 | String | Base64URL 인코딩된 IssuerSigned CBOR | M | null 또는 빈 값 불가 |
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |
| requestedClaims | Map&lt;String, Set&lt;String&gt;&gt; | 네임스페이스별 요청 elementIdentifier 집합 | O | null이면 전체 클레임 포함 |
| dcqlId | String | DCQL credential query 식별자 | M | JSON 키로 사용 |
| holderPrivateKey | PrivateKey | 홀더의 EC 개인키 | O | null이면 DeviceAuth 생략 |
| clientId | String | Verifier의 클라이언트 ID | O | null이면 오류 없이 DeviceAuth 생략 |
| nonce | String | 검증 요청 nonce | O | null이면 오류 없이 DeviceAuth 생략 |
| responseUri | String | 응답 URI | O | null이면 오류 없이 DeviceAuth 생략 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| String | JSON 문자열 {"dcqlId":["vpToken"]} | M | - |

### 함수 선언부
```java
@Deprecated
public static String createVPTokenWithDcqlId(String issuerSignedBase64, String docType, Map<String, Set<String>> requestedClaims, String dcqlId, PrivateKey holderPrivateKey, String clientId, String nonce, String responseUri) throws MdocException
```

### 사용 예시
```java
String vpTokenJson = OID4VPHandler.createVPTokenWithDcqlId(
    issuerSignedBase64,
    MdocConstants.DocType.EUDI_PID_1,
    requestedClaims,
    "pid_credential",
    holderKeyPair.getPrivate(),
    "decentralized_identifier:did:omn:verifier",
    "test-nonce-12345",
    "https://verifier.example.com/response"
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
`기본 MDocVerifier 인스턴스를 생성한다. 신뢰 루트 인증서 없이 생성하며, 인증서 체인 검증은 수행하지 않는다. 서명 검증은 COSE_Sign1 헤더의 x5chain에서 꺼낸 공개키로 수행하지만 이 키를 신뢰 앵커로 확인하지 않으므로 무결성만 보장한다. Issuer를 인증하려면 3.2를 사용한다. requireDeviceAuth와 requireValidityInfo는 false로 시작한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| - | - | 파라미터 없음 | - | - |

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
`신뢰 루트 인증서 목록으로 MDocVerifier 인스턴스를 생성한다. x5chain 인증서를 신뢰 루트로 PKIX 경로 검증하며, 폐기 여부는 확인하지 않는다. null이거나 빈 목록이면 인증서 체인 검증을 건너뛴다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| trustedRootCerts | List&lt;X509Certificate&gt; | 신뢰 루트 인증서 목록 | O | null이거나 빈 목록이면 체인 검증 skip |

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
`DeviceAuth를 포함하여 검증한다. IssuerAuth 서명 검증, 다이제스트 검증, DeviceSignature 검증을 수행한다. 인증서 체인 검증은 수행하지 않는다. 이 함수는 requireDeviceAuth가 false이므로 deviceSigned, deviceAuth, deviceSignature가 없는 DeviceResponse도 통과한다. 이를 거부하려면 requireDeviceAuth(true)를 설정한 인스턴스의 verify(3.10)를 사용한다.`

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
String responseUri = "https://verifier.example.com/response";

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
`신뢰 루트 인증서와 DeviceAuth를 포함한 전체 검증을 수행한다. 인증서 체인 검증, IssuerAuth 서명 검증, 다이제스트 검증, DeviceSignature 검증을 모두 수행한다. 3.5와 같이 requireDeviceAuth가 false이므로 deviceSignature가 없는 DeviceResponse도 통과한다.`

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
    "https://verifier.example.com/response"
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
`ValidityInfo 필수 여부를 저장하고 메서드 체이닝을 위해 인스턴스를 반환한다. 현재 버전에서는 어떤 검증 함수도 이 값을 읽지 않으므로 값과 관계없이 MSO의 validFrom, validUntil을 확인하지 않는다. 만료 확인이 필요하면 애플리케이션에서 validityInfo를 확인한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| require | boolean | ValidityInfo 필수 여부 | M | 기본값 false. 현재는 효과 없음 |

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
`DeviceAuth 없이 mDoc VP Token을 검증한다. IssuerAuth 서명 검증 및 IssuerSignedItem 다이제스트 검증을 수행하고, trustedRootCerts가 있으면 인증서 체인도 검증한다. 첫 번째 Document만 검증하고 x5chain이 필요하며 validityInfo는 확인하지 않는다. requireDeviceAuth(true)가 설정돼 있으면 DeviceAuth 파라미터가 없으므로 항상 실패한다.`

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
`DeviceAuth 파라미터를 포함하여 mDoc VP Token을 검증한다. clientId/nonce/responseUri가 null이면 DeviceAuth 검증을 건너뛴다. Document에 deviceSigned, deviceAuth, deviceSignature가 없으면 requireDeviceAuth(true)를 설정하지 않는 한 검증이 성공한다.`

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
    "https://verifier.example.com/response"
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
    "https://verifier.example.com/response",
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
`호출자가 전달한 Issuer 공개키로 DID 기반(kid 방식) mso_mdoc을 검증한다. x5chain이 필요 없다. IssuerAuth COSE_Sign1 서명과 IssuerSignedItem digest를 검증한다. 인증서 체인 검증과 DeviceAuth 검증은 하지 않으므로 Holder 바인딩은 verifyDeviceAuthOnly로 따로 검증한다. Issuer 공개키는 보통 extractIssuerKid로 얻은 kid의 DID Document에서 조회한다. P-256 Issuer 키만 지원하며 validityInfo는 확인하지 않는다.`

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
    "https://verifier.example.com/response"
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
`Base64URL 또는 Base64로 인코딩된 DeviceResponse에서 첫 번째 Document의 IssuerAuth x5chain(COSE label 33) 인증서 바이트 목록을 추출한다. unprotected header를 먼저 확인하고, 없으면 protected header에서 추출한다. 단일 인증서(ByteString)와 인증서 체인(Array) 형식을 모두 지원한다. DeviceResponse에 documents, issuerSigned, issuerAuth가 없으면 MdocException이 발생한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 또는 Base64 인코딩된 DeviceResponse | M | issuerSigned.issuerAuth 필요 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| List&lt;byte[]&gt; | X.509 인증서 바이트 목록 | O | x5chain이 없으면 null, 첫 번째가 리프 인증서 |

### 함수 선언부
```java
public static List<byte[]> extractX5Chain(String mdocBase64) throws MdocException
```

### 사용 예시
```java
List<byte[]> x5chain = MDocParser.extractX5Chain(vpToken);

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

### 클래스명
`MDocParser`

### 함수명
`isDeviceResponse`

### 함수 설명
`디코딩된 바이트가 CBOR DeviceResponse인지 확인한다. tag 24로 감쌀 수 있는 맵에 비어 있지 않은 "documents" 배열이 있으면 DeviceResponse로 본다. 예외를 던지지 않으며 파싱 오류가 나면 false를 반환한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| decoded | byte[] | decodeBase64 등으로 얻은 CBOR 바이트 | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| boolean | DeviceResponse이면 true | M | 오류 시 false |

### 함수 선언부
```java
public static boolean isDeviceResponse(byte[] decoded)
```

### 사용 예시
```java
byte[] decoded = MDocParser.decodeBase64(vpToken);
boolean isMdoc = decoded != null && MDocParser.isDeviceResponse(decoded);
```

<br>

### 4.10. extractDeviceKeyBytes

### 클래스명
`MDocParser`

### 함수명
`extractDeviceKeyBytes`

### 함수 설명
`DeviceResponse 첫 번째 Document의 MSO에서 Holder deviceKey(COSE_Key)를 꺼내 CBOR로 인코딩한 바이트를 반환한다. 같은 키에 대해 항상 같은 바이트이므로 해시해서 Holder 식별자로 쓸 수 있다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| mdocBase64 | String | Base64URL 또는 Base64 인코딩된 DeviceResponse | M | issuerSigned.issuerAuth 필요 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| byte[] | CBOR 인코딩된 COSE_Key | O | MSO에 deviceKeyInfo가 없으면 null, 파싱 실패 시 MdocException |

### 함수 선언부
```java
public static byte[] extractDeviceKeyBytes(String mdocBase64) throws MdocException
```

### 사용 예시
```java
byte[] deviceKey = MDocParser.extractDeviceKeyBytes(vpToken);
if (deviceKey != null) {
    byte[] thumbprint = MessageDigest.getInstance("SHA-256").digest(deviceKey);
}
```

<br>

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

### 클래스명
`CompactSigner`

### 함수명
`sign`

### 함수 설명
`월렛 또는 HSM 기반 COSE 서명을 위한 함수형 인터페이스이다. 구현체는 키 식별자와 서명 대상 데이터의 해시를 받아 서명 바이트를 반환한다. OID4VCIssuer가 외부 서명 서비스로 mDoc 크레덴셜에 서명할 때 사용한다(패키지 org.omnione.did.mdoc.core.oid4vci). OID4VCIssuer는 issuerKid의 fragment('#' 뒤 부분)를 keyId로, COSE Sig_structure의 SHA-256 해시를 hash로 전달하고, 결과를 발급자 인증서 또는 DID 공개키로 raw R||S로 정규화한다(1.11 참조). 구현체가 던진 MdocException은 issueCredential 호출자에게 그대로 전달된다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| keyId | String | 서명에 사용할 키 식별자 | M | 월렛/HSM 내 키 ID |
| hash | byte[] | COSE Sig_structure의 SHA-256 해시 | M | 해시된 서명 대상 바이트 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| byte[] | 서명 바이트 배열 | M | R\|\|S(64바이트), DER 등 (자동 정규화) |

### 함수 선언부
```java
@FunctionalInterface
public interface CompactSigner {
    byte[] sign(String keyId, byte[] hash) throws MdocException;
}
```

### 사용 예시
```java
CompactSigner walletSigner = (keyId, hash) -> {
    // 월렛 서비스에 서명 위임
    return walletService.signWithKey(keyId, hash);
};

OID4VCIssuer issuer = new OID4VCIssuer(walletSigner, issuerKid, "Secp256r1");
```

<br>

## 데이터 모델

### IssuerSignedDocument

### 클래스명
`IssuerSignedDocument`

### 함수명
`IssuerSignedDocument`

### 함수 설명
`태그된 MSO 바이트와 IssuerSignedItem 목록을 담는 데이터 모델이다. mDoc 발급 과정에서 준비된 MSO와 IssuerSignedItem을 처리 단계 사이에 전달하는 데 내부적으로 사용한다(패키지 org.omnione.did.mdoc.datamodel). getter/setter는 Lombok이 생성한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| taggedMsoBytes | byte[] | Tag 24로 래핑된 MSO CBOR 바이트 | M | COSE Sign1 payload로 사용 |
| issuerSignedItems | List&lt;CBORObject&gt; | Tag 24로 래핑된 IssuerSignedItem 목록 | M | 각 항목은 digestID, random, elementIdentifier, elementValue 포함 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| IssuerSignedDocument | IssuerSignedDocument 인스턴스 | M | 생성자 |

### 함수 선언부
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

### 사용 예시
```java
byte[] taggedMsoBytes = // tag 24로 래핑된 MSO 바이트
List<CBORObject> issuerSignedItems = // IssuerSignedItem CBOR 목록

IssuerSignedDocument doc = new IssuerSignedDocument(taggedMsoBytes, issuerSignedItems);
byte[] msoBytes = doc.getTaggedMsoBytes();
List<CBORObject> items = doc.getIssuerSignedItems();
```

<br>

### DeviceSignedDocument

### 클래스명
`DeviceSignedDocument`

### 함수명
`DeviceSignedDocument`

### 함수 설명
`DeviceResponse 내 Document를 표현하는 데이터 모델로, docType, 다시 구성한 issuerSigned CBOR, deviceSigned CBOR를 담는다. CBOR Document나 전체 DeviceResponse로 변환하는 메서드를 제공한다(패키지 org.omnione.did.mdoc.datamodel). toDocument()는 {docType, issuerSigned, deviceSigned}를, toDeviceResponse()는 {version: "1.0", documents: [document], status: 0}을 반환한다. getter/setter는 Lombok이 생성한다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| docType | String | 문서 타입 식별자 | M | 예: MdocConstants.DocType.EUDI_PID_1 |
| issuerSigned | CBORObject | 필터링된 nameSpaces와 issuerAuth를 포함하는 IssuerSigned CBOR | M | - |
| deviceSigned | CBORObject | deviceNameSpaces와 선택적 deviceAuth를 포함하는 DeviceSigned CBOR | M | - |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| DeviceSignedDocument | DeviceSignedDocument 인스턴스 | M | 생성자 |

### 함수 선언부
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

### 사용 예시
```java
CBORObject issuerSigned = // 다시 구성한 IssuerSigned CBOR
CBORObject deviceSigned = // DeviceSigned CBOR

DeviceSignedDocument doc = new DeviceSignedDocument("eu.europa.ec.eudi.pid.1", issuerSigned, deviceSigned);
CBORObject document = doc.toDocument();
CBORObject deviceResponse = doc.toDeviceResponse();
```

<br>

### MDocClaimsSet

### 클래스명
`MDocClaimsSet`

### 함수명
`MDocClaimsSet`

### 함수 설명
`mDoc 크레덴셜에서 검증된 클레임을 표현하는 불변 데이터 모델이다. 네임스페이스와 elementIdentifier로 클레임을 조회하는 메서드를 제공하며, 생성 후 모든 맵은 수정할 수 없다. MDocVerifier의 static 중첩 클래스이므로 외부 코드에서는 MDocVerifier.MDocClaimsSet으로 참조한다. 값은 4.8과 같이 CBOR에서 변환된다. 텍스트는 String, 정수는 Integer 또는 Long, 바이트 문자열은 byte[], 배열은 List, 맵은 Map이 된다. 태그는 제거되므로 birth_date 같은 full-date 값은 String으로 반환된다.`

### 입력 파라미터

| Parameter | Type | Description | **M/O** | **비고** |
|-----------|------|-------------|---------|----------|
| docType | String | 문서 유형 (예: "eu.europa.ec.eudi.pid.1") | M | - |
| nameSpaces | Map&lt;String, Map&lt;String, Object&gt;&gt; | 네임스페이스별 클레임 맵 | M | 수정 불가 맵으로 감싸 저장 |

### 출력 파라미터

| Type | Description | **M/O** | **비고** |
|------|-------------|---------|----------|
| MDocClaimsSet | 불변 MDocClaimsSet 인스턴스 | M | MDocVerifier의 내부 클래스 |

### 함수 선언부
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

| 메서드 | 설명 |
|--------|------|
| `getDocType()` | 검증한 문서의 docType, 없으면 null |
| `getClaims()` | 모든 네임스페이스의 클레임을 합친 수정 불가 맵. elementIdentifier가 겹치면 뒤 네임스페이스 값이 남는다 |
| `getNameSpaceClaims(String nameSpace)` | 한 네임스페이스의 수정 불가 클레임 맵. 네임스페이스가 없으면 빈 맵 |
| `getNameSpaces()` | 문서에 있는 네임스페이스 이름 목록 |
| `getElementIdentifiers(String nameSpace)` | 한 네임스페이스의 elementIdentifier 목록. 네임스페이스가 없으면 빈 Set |
| `getClaim(String nameSpace, String elementIdentifier)` | 클레임 값, 없으면 null |
| `getStringClaim(String nameSpace, String elementIdentifier)` | 클레임 값의 `toString()`, 없으면 null |
| `getLongClaim(String nameSpace, String elementIdentifier)` | 숫자 클레임 값을 Long으로 반환. 없거나 숫자가 아니면 null |
| `getBooleanClaim(String nameSpace, String elementIdentifier)` | Boolean 클레임 값. 없거나 Boolean이 아니면 null |
| `hasClaim(String nameSpace, String elementIdentifier)` | 네임스페이스에 해당 요소가 있으면 true |

### 사용 예시
```java
// MDocVerifier.verify() 또는 MDocVerifier.verifyWithX5c()의 결과
MDocVerifier.MDocClaimsSet result = MDocVerifier.verifyWithX5c(vpToken, trustedRoots);

// 문서 유형
String docType = result.getDocType();

// 전체 클레임 (네임스페이스 통합)
Map<String, Object> allClaims = result.getClaims();

// 네임스페이스별 클레임
Map<String, Object> pidClaims = result.getNameSpaceClaims("eu.europa.ec.eudi.pid.1");

// 네임스페이스 목록
Set<String> namespaces = result.getNameSpaces();

// 네임스페이스의 elementIdentifier 목록
Set<String> elements = result.getElementIdentifiers("eu.europa.ec.eudi.pid.1");

// 타입별 개별 클레임 접근
String familyName = result.getStringClaim("eu.europa.ec.eudi.pid.1", "family_name");
Long age = result.getLongClaim("eu.europa.ec.eudi.pid.1", "age_in_years");
Boolean ageOver18 = result.getBooleanClaim("eu.europa.ec.eudi.pid.1", "age_over_18");

// 클레임 존재 여부
boolean hasName = result.hasClaim("eu.europa.ec.eudi.pid.1", "family_name");
```

<br>

## 보조 유틸리티

SDK 구현을 돕는 보조 클래스다. 같은 일을 하는 주요 API가 있으면 주요 API를 쓰는 것을 권장한다.

### KeyUtil

| 메서드 | 설명 |
|--------|------|
| `public static PrivateKey getPrivateKeyObject(byte[] key)` | PKCS8 DER 바이트로 EC PrivateKey를 만든다. 잘못된 입력이면 RuntimeException |
| `public static PublicKey getPublicKeyObject(byte[] publicKeyBytes)` | X.509 SubjectPublicKeyInfo DER 바이트로 EC PublicKey를 만든다. 잘못된 입력이면 RuntimeException |
| `public static byte[] unCompressPublicKey(byte[] compressedPublicKey)` | 압축 또는 비압축 P-256(secp256r1) point를 디코딩해 X.509 SubjectPublicKeyInfo DER 인코딩으로 반환한다. 실패하면 RuntimeException(잘못된 point는 IllegalArgumentException) |
| `public static String calculateX5tS256(String base64Cert)` | Base64 DER 인증서의 SHA-256 thumbprint를 Base64URL(패딩 없음)로 반환한다. 잘못된 Base64이면 IllegalArgumentException |

### CoseSignatureUtils

| 메서드 | 설명 |
|--------|------|
| `public static String mapCoseAlgToJca(int coseAlg)` | COSE 알고리즘을 JCA 서명 이름으로 바꾼다. -7은 SHA256withECDSA, -35는 SHA384withECDSA, -36은 SHA512withECDSA이며 그 밖의 값도 SHA256withECDSA를 반환한다 |
| `public static int getComponentLength(int coseAlg)` | R, S 각각의 바이트 길이. -7은 32, -35는 48, -36은 66, 그 밖의 값은 32 |
| `public static byte[] convertRawToDer(byte[] rawSignature)` | raw R‖S(절반씩 분할)를 DER ECDSA 서명으로 변환한다. DER 길이를 1바이트로만 쓰므로 P-256, P-384는 맞지만 P-521은 맞지 않는다 |
| `public static byte[] convertDerToRaw(byte[] derSignature, int coseAlg)` | DER ECDSA 서명을 `coseAlg`의 성분 길이로 raw R‖S로 변환한다. DER 길이가 짧은 형식이라고 가정하므로 P-521 서명은 처리하지 못한다 |
