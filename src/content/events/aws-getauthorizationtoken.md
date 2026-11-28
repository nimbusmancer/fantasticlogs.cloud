---
title: GetAuthorizationToken
description: "Requests a temporary authentication token for private Amazon ECR registries."
tactics:
  - initial-access
  - persistence
  - privilege-escalation
  - stealth
techniques:
  - T1078.004
csp: AWS
service: AWS - ECR
tags: ["AWS", "ECR"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns a base64-encoded registry authorization token valid for 12 hours. Its permissions follow the requesting IAM principal's ECR access; it does not grant arbitrary pull or push rights. The `registryIds` parameter is deprecated. Token issuance is separate from registry authentication and image operations.

### Security Context

Normal image builds and deployments request these tokens. Account abuse can use the same operation (contextual T1078.004), but issuance is not proof of unsecured credential discovery, metadata theft, or container escape. Establish repository permissions and actual image access separately.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ecr.amazonaws.com` and `eventName: GetAuthorizationToken`. Write-only CloudTrail trails do not capture read-only management events; ensure Read or All management events are enabled on your trail or event data store. Check `errorCode` and `errorMessage`; `responseElements: null` is expected because CloudTrail omits sensitive token values.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.sessionContext.ec2RoleDelivery` | Caller, role session provenance, and EC2 IMDS version (`2.0` vs. `1.0`) when applicable. |
| `awsRegion`, `recipientAccountId` | Regional and account context; not a list of repositories the token can access. |
| `responseElements` | Expected `null` in CloudTrail; the registry authorization token is not logged. |
| `eventTime`, `requestID`, `eventID` | Timeline and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting client context, useful for spotting IMDS credential use outside EC2. |
| `errorCode`, `errorMessage` | Distinguish denied token requests from issued tokens. |

### What to Investigate

1. Confirm the outcome and compare the caller, source IP, and timing with an approved build, deploy, or operator workflow. Review failed attempts separately.
2. When an EC2 instance role (`AssumedRole` with `ec2RoleDelivery`) invokes this API from an external IP address, investigate potential instance-credential theft via SSRF or host compromise.
3. Review identity and repository policies and correlate subsequent image-read or upload API activity. Token issuance alone shows neither pull nor push.
4. Correlate [PutImage](/events/aws-putimage/) and changes to image digests where relevant; confirm consumer impact before claiming a backdoored deployment.

### Sample Event

**Synthetic scenario.** An EC2 instance role session (`OccamyPipelineRole` on `i-0123456789abcdef0`, delivered via IMDSv2) requests an ECR registry token from an external IP (`203.0.113.66`). The sample does not independently prove a compromised container, arbitrary registry access, or image modification. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAOCCAMYPIPELIN0223:i-0123456789abcdef0",
    "arn": "arn:aws:sts::555123456789:assumed-role/OccamyPipelineRole/i-0123456789abcdef0",
    "accountId": "555123456789",
    "accessKeyId": "ASIAOCCAMYIMDSSESS01",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAOCCAMYPIPELIN0223",
        "arn": "arn:aws:iam::555123456789:role/OccamyPipelineRole",
        "accountId": "555123456789",
        "userName": "OccamyPipelineRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T21:09:14Z",
        "mfaAuthenticated": "false"
      },
      "ec2RoleDelivery": "2.0"
    }
  },
  "eventTime": "2026-04-15T21:13:02Z",
  "eventSource": "ecr.amazonaws.com",
  "eventName": "GetAuthorizationToken",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ecr.get-authorization-token",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100111010",
  "eventID": "90000000-0000-4000-8000-000100111011",
  "readOnly": true,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "api.ecr.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [GetAuthorizationToken API](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetAuthorizationToken.html)
- [Private registry authentication in Amazon ECR](https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html)
- [ECR CloudTrail logging](https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
