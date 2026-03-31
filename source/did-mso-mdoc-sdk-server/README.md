# mso-mdoc SDK Guide
This document is a guide for using the OpenDID mso-mdoc SDK, providing functionality to issue, verify, and present mso-mdoc based mDL required by Open DID.


## S/W Specifications
| Category | Details                |
|------|----------------------------|
| Language  | Java 21|
| Build System  | Gradle 8.8 |

<br>

## Build Instructions
: Since this SDK is a Gradle project, Gradle must be installed
1. Open the `build.gradle` file of the project and add the following content:
```groovy
plugins {
    id 'java-library'
}

repositories {
    mavenCentral()
    maven { url 'https://jitpack.io' }
}

group = 'com.omnione.did'

jar {
    archiveBaseName.set('did-mso-mdoc-sdk-server')
    archiveVersion.set('3.0.0')
    archiveClassifier.set('')
}

java {
    sourceCompatibility = '21'
    targetCompatibility = '21'
}

dependencies {
    implementation 'com.fasterxml.jackson.core:jackson-core:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.15.2'
    implementation 'com.upokecenter:cbor:4.5.2'
    implementation 'com.github.cose-wg:COSE-JAVA:1.1.0'
    api 'org.bouncycastle:bcprov-jdk18on:1.77'
}
```

2. In the IDE, open the `Gradle task` window and execute the `build > build` task for the project, or run `./gradlew clean build` in a terminal.
3. Once the execution is complete, the `did-mso-mdoc-sdk-server-3.0.0.jar` file will be generated in the `{projectPath}/build/libs/` folder.

<br>

## SDK Integration Instructions
1. Copy the `did-mso-mdoc-sdk-server-3.0.0.jar` file to the `libs` directory of your app project.
2. Add the following dependencies to the build.gradle file of your app project:

```groovy
    implementation 'com.fasterxml.jackson.core:jackson-core:2.15.2'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.15.2'
    implementation 'com.upokecenter:cbor:4.5.2'
    implementation 'com.github.cose-wg:COSE-JAVA:1.1.0'
    api 'org.bouncycastle:bcprov-jdk18on:1.77'

    implementation files('libs/did-mso-mdoc-sdk-server-3.0.0.jar')
```

3. Synchronize `Gradle` to ensure that the dependencies are added correctly.

<br>

## API Specification
| Category | API Documentation Link |
|------|----------------------------|
| OID4VCIssuer  | [mso-mdoc SDK Server - OID4VCIssuer API](../../docs/api/MSO_MDOC_SDK_SERVER_API.md) |
| OID4VPHandler  | [mso-mdoc SDK Server - OID4VPHandler API](../../docs/api/MSO_MDOC_SDK_SERVER_API.md) |
| MDocVerifier  | [mso-mdoc SDK Server - MDocVerifier API](../../docs/api/MSO_MDOC_SDK_SERVER_API.md) |
| MDocParser  | [mso-mdoc SDK Server - MDocParser API](../../docs/api/MSO_MDOC_SDK_SERVER_API.md) |
| IssuerSignedItemFilter  | [mso-mdoc SDK Server - IssuerSignedItemFilter API](../../docs/api/MSO_MDOC_SDK_SERVER_API.md) |

### OID4VCIssuer
The OID4VCIssuer provides functionality for issuing mso-mdoc based Verifiable Credentials via the OID4VCI protocol.<br>
Key features include:

* <b>Issue Credential</b>: Issues an mDoc credential with MSO (Mobile Security Object) and IssuerSignedItems.
* <b>Issue Credential with JWK</b>: Issues an mDoc credential with JWK-based device key binding.
* <b>X.509 Certificate Chain</b>: Supports issuing credentials with x5c certificate chain in the COSE_Sign1 header.
* <b>CompactSigner</b>: Supports wallet/HSM-based signing via the CompactSigner functional interface.

### OID4VPHandler
The OID4VPHandler provides functionality for creating Verifiable Presentation tokens via the OID4VP protocol.<br>
Key features include:

* <b>Create VP Token</b>: Creates a VP Token as a Base64URL-encoded DeviceResponse CBOR structure.
* <b>Selective Disclosure</b>: Filters IssuerSignedItems by namespace and element identifier.
* <b>DeviceAuth</b>: Supports COSE_Sign1 device authentication per ISO/IEC 18013-5.
* <b>DCQL ID</b>: Supports wrapping VP Tokens in DCQL (Digital Credentials Query Language) JSON format.

### MDocVerifier
The MDocVerifier provides functionality for verifying mDoc credentials.<br>
Key features include:

* <b>IssuerAuth Verification</b>: Verifies the COSE_Sign1 signature of IssuerAuth using the issuer's public key from x5chain.
* <b>Digest Verification</b>: Verifies IssuerSignedItem digests against MSO valueDigests.
* <b>Certificate Chain Validation</b>: Validates the issuer's certificate chain against trusted root certificates (PKIX).
* <b>DeviceAuth Verification</b>: Verifies the device authentication signature using the device key from MSO.
* <b>Claims Extraction</b>: Extracts verified claims organized by namespace into MDocClaimsSet.

### MDocParser
The MDocParser provides CBOR parsing utilities for mDoc structures.<br>
Key features include:

* <b>Base64 Decoding</b>: Flexible Base64URL and standard Base64 decoding.
* <b>Structure Extraction</b>: Extracts DeviceResponse, Document, IssuerAuth, MSO, x5chain, and device key.
* <b>CBOR Conversion</b>: Converts CBOR objects to Java types with automatic tag 24 handling.

<br/>

## Data Class
These are the Data classes used in the OpenDID mso-mdoc SDK Server, and their main functions are as follows:
* <b>IssuerSignedDocument</b>: Holds the tagged MSO bytes and IssuerSignedItems list during credential generation.
* <b>DeviceSignedDocument</b>: Represents a Document within a DeviceResponse, containing docType, issuerSigned, and deviceSigned.
* <b>MDocClaimsSet</b>: Represents verified claims extracted from an mDoc, organized by namespace with typed accessors.
