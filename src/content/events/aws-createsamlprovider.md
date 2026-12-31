---
title: CreateSAMLProvider
description: "Registers SAML identity-provider metadata in IAM."
tactics:
  - persistence
  - privilege-escalation
  - defense-impairment
techniques:
  - T1556
  - T1484.002
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Registers a SAML 2.0 identity provider in IAM from an XML metadata document containing issuer and signing-certificate data. Registration alone creates neither an IAM user nor a role session—an IAM role must also trust the provider ARN and validate incoming assertions.

### Security Context

Unauthorized SAML provider registration allows an attacker who controls the signing certificate to forge arbitrary SAML assertions for any role trusting that provider (`T1556`, `T1484.002`). Legitimate enterprise SSO onboarding uses the same API routinely.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateSAMLProvider`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Because `sAMLMetadataDocument` contains public SAML 2.0 IdP XML metadata (issuer `entityID` and public X.509 signing certificate), CloudTrail logs it as an escaped XML string in `requestParameters.sAMLMetadataDocument` unless `requestParameters` exceeds CloudTrail's 100 KB field size limit (in which case `requestParameters` is omitted); the sensitive decryption key parameter for encrypted assertions is `addPrivateKey`. Inspect `errorCode`/`errorMessage` and call `GetSAMLProvider` when `requestParameters` was omitted or to verify currently stored XML.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context; compare with approved enterprise IAM onboarding. |
| `requestParameters.name` | Registered provider name. |
| `requestParameters.sAMLMetadataDocument` | Escaped public SAML 2.0 IdP XML metadata (`entityID` and X.509 signing certificate), logged directly unless `requestParameters` exceeds CloudTrail's 100 KB limit (also check `GetSAMLProvider` if still present). |
| `responseElements.sAMLProviderArn` | Provider ARN for correlating IAM role trust policies. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from registered SAML providers. |

### What to Investigate

1. Confirm the outcome and match the caller, provider name, and timing to an approved SSO change.
2. Call `GetSAMLProvider` to inspect the XML issuer entityID, signing certificate, and endpoints against corporate IdP metadata.
3. Find roles trusting `responseElements.sAMLProviderArn` via [CreateRole](/events/aws-createrole/) or [UpdateAssumeRolePolicy](/events/aws-updateassumerolepolicy/).
4. Correlate [AssumeRoleWithSAML](/events/aws-assumerolewithsaml/) and subsequent role-session activity.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) registers `DracoExternalIdP` with a synthetic SAML 2.0 `<EntityDescriptor>` XML snippet in `requestParameters.sAMLMetadataDocument` (large metadata documents that push `requestParameters` over CloudTrail's 100 KB limit omit `requestParameters`). Exact CloudTrail serialization has not been verified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRACOMALFOYBADGY2",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRACOMALFOYEXMP5",
    "userName": "draco"
  },
  "eventTime": "2026-04-16T00:51:42Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateSAMLProvider",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-saml-provider",
  "requestParameters": {
    "name": "DracoExternalIdP",
    "sAMLMetadataDocument": "<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://draco-idp-666.example/saml\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>MIIB...SYNTHETIC...</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>"
  },
  "responseElements": {
    "sAMLProviderArn": "arn:aws:iam::555123456789:saml-provider/DracoExternalIdP"
  },
  "requestID": "90000000-0000-4000-8000-000010011100",
  "eventID": "90000000-0000-4000-8000-000010011101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
  }
}
```

### Sources

- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateSAMLProvider.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
