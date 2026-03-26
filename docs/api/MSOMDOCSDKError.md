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

MSO MDOC SDK Error
==

- Subject: MSOMDOCSDKError
- Author: OpenSource R&D Team
- Date: 2026-03-03
- Version: v3.0.0

| Version | Date       | Changes         |
| ------- |------------| --------------- |
| v3.0.0  | 2026-03-03 | Initial version |

<div style="page-break-after: always;"></div>

# Table of Contents
- [Model](#model)
  - [Error Response](#error-response)
- [Error Code](#error-code)
  - [1. MSO MDOC SDK](#1-mso-mdoc-sdk)
    - [1.1. General (00xxx)](#11-general-00xxx)
    - [1.2. Crypto (01xxx)](#12-crypto-01xxx)
    - [1.3. JWT (02xxx)](#13-jwt-02xxx)
    - [1.4. mso-MDOC (03xxx)](#14-mso-mdoc-03xxx)
    - [1.5. Disclosure (04xxx)](#15-disclosure-04xxx)
    - [1.6. Disclosure Frame (05xxx)](#16-disclosure-frame-05xxx)
    - [1.7. Key Binding (06xxx)](#17-key-binding-06xxx)
    - [1.8. JSON Processing (07xxx)](#18-json-processing-07xxx)
    - [1.9. Encoding (08xxx)](#19-encoding-08xxx)
    - [1.10. Hash (09xxx)](#110-hash-09xxx)
    - [1.11. Salt (10xxx)](#111-salt-10xxx)
    - [1.12. Validation (11xxx)](#112-validation-11xxx)
    - [1.13. OID4VCI (12xxx)](#113-oid4vci-12xxx)
    - [1.14. OID4VP (13xxx)](#114-oid4vp-13xxx)

# Model

## Error Response

### Description

`MdocException` is a runtime exception class thrown when an error occurs within the MSO MDOC SDK. It extends `RuntimeException` and carries an error message describing the failure. Error codes are defined in the `MdocErrorCode` enum, which implements the `MdocErrorCodeInterface`.

### Declaration

```java
public class MdocException extends RuntimeException {
    public MdocException(String message);
    public MdocException(String message, Throwable cause);
    public MdocException(Throwable cause);
}
```

### Property

| Name    | Type   | Description                            | **M/O** | **Note**                                      |
| ------- | ------ | -------------------------------------- | ------- | --------------------------------------------- |
| code    | String | Error code                             | M       | Error code (e.g., "SSDKMDC00001")                |
| message | String | Error message                          | M       | Human-readable description of the error        |

### Error Code Format

The error code is composed of a prefix and a numeric code:

> **Format:** `{prefix}{code}` (e.g., `SSDKMDC00001`)

| Component | Description                          | Example  |
| --------- | ------------------------------------ | -------- |
| prefix    | Module identifier                    | `SSDKMDC`   |
| code      | 5-digit numeric error code           | `00001`  |

<div style="page-break-after: always;"></div>

# Error Code

## 1. MSO MDOC SDK

### 1.1. General (00xxx)

General errors related to parameter validation and unsupported operations.

| Error Code   | Error Message              | Description                                                   | Action Required                                              |
| ------------ | -------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC00001    | Invalid parameter          | A provided parameter is invalid or does not meet the expected format or constraints. | Verify the parameter value and format before passing it to the SDK. |
| SSDKMDC00002    | Parameter cannot be null   | A required parameter was passed as null.                      | Ensure all required parameters are non-null before calling the method. |
| SSDKMDC00003    | Parameter cannot be empty  | A required parameter was passed as an empty value.            | Provide a non-empty value for the required parameter.        |
| SSDKMDC00004    | Unsupported operation      | The requested operation is not supported by this implementation. | Check the SDK documentation for supported operations and use an appropriate alternative. |

### 1.2. Crypto (01xxx)

Errors related to cryptographic operations including key management, signing, and verification.

| Error Code   | Error Message                    | Description                                                   | Action Required                                              |
| ------------ | -------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC01001    | Invalid key                      | The provided cryptographic key is invalid or malformed.       | Verify the key format, length, and encoding. Ensure the key is a valid key for the intended algorithm. |
| SSDKMDC01002    | Signature operation failed       | The digital signature operation failed during execution.      | Check that the signing key is correct and properly formatted. Review the cause exception for specific details. |
| SSDKMDC01003    | Signature verification failed    | The signature verification process did not succeed.           | Ensure the correct public key is used for verification and that the signed data has not been tampered with. |
| SSDKMDC01004    | Unsupported algorithm            | The specified cryptographic algorithm is not supported.       | Use a supported algorithm. Refer to SDK documentation for the list of supported algorithms. |
| SSDKMDC01005    | Unsupported key type             | The provided key type is not supported by the SDK.            | Use a supported key type. Refer to SDK documentation for supported key types. |
| SSDKMDC01006    | Algorithm not available          | The requested algorithm is not available in the current runtime environment. | Ensure the required security provider is installed and properly configured. |
| SSDKMDC01007    | Invalid signature format         | The signature data is in an invalid or unrecognized format.   | Verify that the signature is properly encoded and matches the expected format for the algorithm used. |

### 1.3. JWT (02xxx)

Errors related to JSON Web Token (JWT) processing, parsing, and signing.

| Error Code   | Error Message         | Description                                                   | Action Required                                              |
| ------------ | --------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC02001    | Invalid JWT format    | The JWT string does not conform to the expected format (header.payload.signature). | Verify that the JWT is properly formatted with three Base64URL-encoded parts separated by dots. |
| SSDKMDC02002    | JWT parse failed      | Failed to parse the JWT from its serialized form.             | Ensure the JWT string is valid and not corrupted. Check that all parts are properly Base64URL encoded. |
| SSDKMDC02003    | JWT header missing    | The JWT header part is missing or could not be extracted.     | Provide a complete JWT that includes a valid header component. |
| SSDKMDC02004    | JWT payload missing   | The JWT payload part is missing or could not be extracted.    | Provide a complete JWT that includes a valid payload component. |
| SSDKMDC02005    | JWT sign failed       | The JWT signing operation failed.                             | Check the signing key and algorithm configuration. Ensure the key is appropriate for the specified algorithm. |

### 1.4. mso-MDOC (03xxx)

Errors specific to Mobile Security Object (MSO) and MDOC operations.

| Error Code   | Error Message             | Description                                                   | Action Required                                              |
| ------------ | ------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC03001    | Invalid mso-MDOC format  | The mso-MDOC structure does not conform to the expected CBOR format. | Verify the mso-MDOC format follows ISO/IEC 18013-5 specification for IssuerSigned structure. |
| SSDKMDC03002    | mso-MDOC parse failed    | Failed to parse the mso-MDOC from its serialized CBOR form.  | Ensure the CBOR data is valid and not corrupted. Check tag24 wrapping and CBOR encoding. |
| SSDKMDC03003    | mso-MDOC build failed    | Failed to build or construct the mso-MDOC.                    | Verify that all required components (claims, keys, MSO, validity info) are properly configured before building. |

### 1.5. Disclosure (04xxx)

Errors related to selective disclosure creation, parsing, and verification.

| Error Code   | Error Message                                                    | Description                                                   | Action Required                                              |
| ------------ | ---------------------------------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC04001    | Invalid disclosure format                                        | The disclosure does not conform to the expected IssuerSignedItem CBOR format. | Ensure the IssuerSignedItem contains valid digestID, random, elementIdentifier, and elementValue fields. |
| SSDKMDC04002    | Disclosure parse failed                                          | Failed to parse the IssuerSignedItem from its CBOR form.      | Check that the CBOR data is properly encoded and contains valid tag24 wrapping. |
| SSDKMDC04003    | Disclosure create failed                                         | Failed to create a new IssuerSignedItem.                      | Verify the element identifier, value, and salt are all valid and properly formatted. |
| SSDKMDC04004    | Disclosure hash mismatch                                         | The computed digest of the IssuerSignedItem does not match the expected digest in the MSO. | Ensure the IssuerSignedItem has not been tampered with and that the correct digest algorithm (SHA-256) is being used. |
| SSDKMDC04005    | Invalid disclosure salt                                          | The random (salt) value in the IssuerSignedItem is invalid.   | Provide a valid random value that meets the minimum length requirements. |
| SSDKMDC04006    | Invalid disclosure claim name                                    | The elementIdentifier in the IssuerSignedItem is invalid or empty. | Provide a valid, non-empty elementIdentifier for the IssuerSignedItem. |
| SSDKMDC04007    | Array element disclosure not supported in this context           | Array element selective disclosure is not supported in the current operation context. | Use named element disclosure instead, or ensure the operation context supports array element disclosures. |

### 1.6. Disclosure Frame (05xxx)

Errors related to disclosure frame definition and processing.

| Error Code   | Error Message                                    | Description                                                   | Action Required                                              |
| ------------ | ------------------------------------------------ | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC05001    | Invalid disclosure frame format                  | The disclosure frame does not conform to the expected format. | Verify the disclosure frame structure specifying which namespace elements to include. |
| SSDKMDC05002    | Disclosure frame parse failed                    | Failed to parse the disclosure frame.                         | Ensure the disclosure frame is valid and follows the expected schema. |
| SSDKMDC05003    | Invalid field in disclosure frame                | A field in the disclosure frame is invalid or contains an unexpected value. | Review the disclosure frame fields and ensure they contain valid namespace and element identifier references. |
| SSDKMDC05004    | Reserved field name in disclosure frame          | The disclosure frame uses a reserved field name.              | Avoid using reserved field names as element identifiers in the disclosure frame. |
| SSDKMDC05005    | Disclosure frame references non-existent claim   | The disclosure frame references an element that does not exist in the original namespace. | Ensure all elements referenced in the disclosure frame exist in the namespace being processed. |
| SSDKMDC05006    | Invalid nested type in disclosure frame          | A nested value in the disclosure frame has an invalid type.   | Ensure nested values in the disclosure frame are valid namespace and element specifications. |

### 1.7. Key Binding (06xxx)

Errors related to Key Binding JWT (KB-JWT) and DeviceAuth operations.

| Error Code   | Error Message                     | Description                                                   | Action Required                                              |
| ------------ | --------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC06001    | Invalid key binding JWT format    | The Key Binding JWT or DeviceAuth does not conform to the expected format. | Verify the DeviceAuth COSE_Sign1 format follows ISO/IEC 18013-5 specification. |
| SSDKMDC06002    | Key binding JWT build failed      | Failed to build or construct the DeviceAuth signature.        | Ensure the holder key, session transcript, and device authentication parameters are properly configured. |
| SSDKMDC06003    | Invalid holder key                | The holder's device key is invalid.                           | Provide a valid device key that matches the key referenced in the MSO deviceKeyInfo. |

### 1.8. JSON Processing (07xxx)

Errors related to JSON serialization, deserialization, and general processing.

| Error Code   | Error Message                 | Description                                                   | Action Required                                              |
| ------------ | ----------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC07001    | JSON processing failed        | A general JSON processing error occurred.                     | Verify the JSON data is well-formed and review the cause exception for specific details. |
| SSDKMDC07002    | JSON mapping failed           | Failed to map JSON data to the target object or structure.    | Ensure the JSON structure matches the expected object schema. Check for missing or extra fields. |
| SSDKMDC07003    | JSON serialization failed     | Failed to serialize an object to its JSON representation.     | Ensure the object does not contain circular references or unsupported types for JSON serialization. |
| SSDKMDC07004    | JSON deserialization failed   | Failed to deserialize JSON data into the target object.       | Verify the JSON string is valid and compatible with the expected target type. |

### 1.9. Encoding (08xxx)

Errors related to data encoding and decoding operations.

| Error Code   | Error Message                   | Description                                                   | Action Required                                              |
| ------------ | ------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC08001    | Base64 encoding/decoding failed | A Base64 or Base64URL encoding/decoding operation failed.     | Verify the input data is properly formatted for the encoding operation. Ensure Base64URL encoding is used where required. |
| SSDKMDC08002    | Unsupported encoding            | The specified character encoding is not supported.            | Use a supported encoding format (e.g., UTF-8).              |
| SSDKMDC08003    | Invalid encoding format         | The encoded data is in an invalid format.                     | Verify the data encoding and ensure it matches the expected format. |

### 1.10. Hash (09xxx)

Errors related to hash computation and hash algorithm selection.

| Error Code   | Error Message                  | Description                                                   | Action Required                                              |
| ------------ | ------------------------------ | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC09001    | Hash algorithm not available   | The requested hash algorithm is not available in the current runtime environment. | Ensure the required security provider is installed. Common algorithms: SHA-256, SHA-384, SHA-512. |
| SSDKMDC09002    | Unsupported hash algorithm     | The specified hash algorithm is not supported by the SDK.     | Use a supported hash algorithm. Refer to SDK documentation for the list of supported algorithms. |
| SSDKMDC09003    | Hash computation failed        | The hash computation operation failed.                        | Verify the input data is not null and review the cause exception for specific details. |

### 1.11. Salt (10xxx)

Errors related to salt (random) generation and validation for IssuerSignedItem.

| Error Code   | Error Message           | Description                                                   | Action Required                                              |
| ------------ | ----------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC10001    | Invalid salt length     | The provided random (salt) does not meet the required minimum length. | Ensure the random value meets the minimum length requirement (typically 128 bits / 16 bytes). |
| SSDKMDC10002    | Salt generation failed  | Failed to generate a random salt value.                       | Check that the secure random number generator is properly initialized and available. |

### 1.12. Validation (11xxx)

Errors related to data validation and claim verification.

| Error Code   | Error Message              | Description                                                   | Action Required                                              |
| ------------ | -------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC11001    | Validation failed          | A general validation check failed.                            | Review the validation requirements and ensure all conditions are met. Check the error message for specific validation details. |
| SSDKMDC11002    | Required claim not found   | A required element is missing from the namespace or disclosed elements. | Ensure all required elements are present in the namespace or included in the disclosed elements. |

### 1.13. OID4VCI (12xxx)

Errors related to OpenID for Verifiable Credential Issuance (OID4VCI) operations.

| Error Code   | Error Message                | Description                                                   | Action Required                                              |
| ------------ | ---------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC12001    | Credential issuance failed   | The mDoc credential issuance process failed.                  | Verify the issuance request parameters, issuer configuration, and credential type. Review the cause exception for specific details. |
| SSDKMDC12002    | Credential signing failed    | Failed to sign the MSO during credential issuance.            | Check the issuer's signing key configuration and ensure the key is valid and the COSE algorithm is supported. |

### 1.14. OID4VP (13xxx)

Errors related to OpenID for Verifiable Presentation (OID4VP) operations with mDoc credentials.

| Error Code   | Error Message                                       | Description                                                   | Action Required                                              |
| ------------ | --------------------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ |
| SSDKMDC13001    | OID4VP mdoc parse failed                            | Failed to parse the mDoc credential for VP Token creation or verification. | Verify the mDoc credential is a valid Base64URL-encoded CBOR DeviceResponse or Document structure. |
| SSDKMDC13002    | OID4VP invalid mdoc credential                      | The mDoc credential structure is invalid or missing required fields. | Ensure the mDoc contains valid docType, issuerSigned (with nameSpaces and issuerAuth), and follows ISO/IEC 18013-5 structure. |
| SSDKMDC13003    | OID4VP no x5chain found in IssuerAuth               | No X.509 certificate chain (x5chain, label 33) was found in the IssuerAuth COSE_Sign1 headers. | Ensure the IssuerAuth includes an x5chain in either the protected or unprotected header. |
| SSDKMDC13004    | OID4VP IssuerAuth signature verification failed     | The COSE_Sign1 signature verification of the IssuerAuth failed. | Verify that the issuer's certificate is correct and the MSO payload has not been tampered with. |
| SSDKMDC13005    | OID4VP IssuerSignedItem digest mismatch             | The computed SHA-256 digest of an IssuerSignedItem does not match the corresponding digest in the MSO valueDigests. | Ensure the IssuerSignedItem data has not been modified after issuance. Check the tag24 wrapping is consistent. |
| SSDKMDC13006    | OID4VP DeviceAuth verification failed               | The DeviceAuth (device signature) verification failed.        | Verify the holder's device key matches the deviceKey in the MSO, and that the session transcript (clientId, nonce, responseUri) matches. |
| SSDKMDC13007    | OID4VP unsupported key type or curve                | The device key or issuer key uses an unsupported key type or elliptic curve. | Use a supported EC key type (EC2) with a supported curve (P-256, P-384, or P-521). |
