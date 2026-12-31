---
title: CreateOpenIDConnectProvider
description: "Registers an OIDC identity provider in IAM."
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

Registers an OpenID Connect (OIDC) identity provider issuer URL and allowed audience (`clientIDList`) values in IAM. A supplied TLS certificate thumbprint must be a 40-character SHA-1 hex string; `thumbprintList` is optional (`Required: No`) across the board—if omitted, IAM automatically retrieves and uses the top intermediate CA thumbprint of the OIDC provider's server certificate (so an absent `requestParameters.thumbprintList` does not by itself imply the issuer is backed by AWS's trusted root CA library). Registration alone creates neither an IAM user nor a role session—an IAM role must also trust the provider and validate token claims.

### Security Context

Unauthorized OIDC provider registration can establish a backdoor federation trust path (`T1556`, `T1484.002`). Legitimate CI/CD (GitHub Actions, GitLab) and EKS IRSA onboarding uses the same API routinely. Confirm role trust policies and actual `AssumeRoleWithWebIdentity` usage before asserting compromise.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateOpenIDConnectProvider`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Inspect `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context; compare against approved identity/IaC teams. |
| `requestParameters.url`, `requestParameters.clientIDList` | OIDC issuer URL and allowed `aud` client IDs. |
| `requestParameters.thumbprintList` | Optional TLS certificate SHA-1 thumbprints (distinct from token signing keys). |
| `responseElements.openIDConnectProviderArn` | Created provider ARN for correlating IAM role trust policies. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from registered providers. |

### What to Investigate

1. Confirm the outcome and match the caller, issuer URL, and timing to an approved identity/CI onboarding ticket.
2. Verify issuer domain ownership, configured audiences, and OIDC discovery metadata.
3. Search IAM roles trusting the provider ARN and check [UpdateAssumeRolePolicy](/events/aws-updateassumerolepolicy/) or [CreateRole](/events/aws-createrole/) for overly broad `sub`/`aud` conditions.
4. Correlate [AssumeRoleWithWebIdentity](/events/aws-assumerolewithwebidentity/) and subsequent role activity.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) registers a fictional OIDC issuer (`https://draco-idp-666.example`) with a placeholder 40-char SHA-1 thumbprint. No trusting IAM role or token exchange is shown. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T23:58:02Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateOpenIDConnectProvider",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-open-id-connect-provider",
  "requestParameters": {
    "url": "https://draco-idp-666.example",
    "clientIDList": [
      "draco-attacker-app"
    ],
    "thumbprintList": [
      "0123456789abcdef0123456789abcdef01234567"
    ]
  },
  "responseElements": {
    "openIDConnectProviderArn": "arn:aws:iam::555123456789:oidc-provider/draco-idp-666.example"
  },
  "requestID": "90000000-0000-4000-8000-000010010100",
  "eventID": "90000000-0000-4000-8000-000010010101",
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

- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc_verify-thumbprint.html)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
