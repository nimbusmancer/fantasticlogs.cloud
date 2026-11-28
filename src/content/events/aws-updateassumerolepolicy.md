---
title: UpdateAssumeRolePolicy
description: "Replaces an IAM role trust policy, changing the conditions for assuming it."
tactics:
  - persistence
  - privilege-escalation
  - defense-impairment
techniques:
  - T1098.003
  - T1484.002
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Updates an IAM role's trust policy with the submitted document. Treat this as a complete replacement of the trust document, not necessarily an additive change. The role's permissions policies are separate.

### Security Context

An unauthorized trust change can establish a cross-account or federated backdoor into a privileged role (T1098.003 and T1484.002) or remove safeguards such as `sts:ExternalId`, MFA, or OIDC `sub` conditions. Approved federation and workload changes use the same operation. An account principal such as `arn:aws:iam::555666661337:root` delegates trust to that AWS account; it is not restricted to its root user and does not automatically authorize every identity there — cross-account callers also need IAM permission to call `sts:AssumeRole`, and all trust conditions must be satisfied.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: UpdateAssumeRolePolicy`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; distinguish the caller from the target role. |
| `requestParameters.roleName` | Role whose trust policy changed; the name does not establish its privilege level. |
| `requestParameters.policyDocument` | Complete submitted trust document (URL-encoded or JSON-escaped); decode and compare with its predecessor. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed trust updates. |

### What to Investigate

1. Confirm the request outcome, calling identity, account, and approved change. A recorded attempt is not necessarily a completed change.
2. Recover the previous trust policy and compare principals (`AWS`, `Federated`, `Service`), actions (`sts:AssumeRole`, `sts:AssumeRoleWithWebIdentity`, `sts:AssumeRoleWithSAML`), and `Condition` blocks. Watch for removed `sts:ExternalId` or overly broad OIDC conditions.
3. Verify cross-account authorization and the role's effective permissions, including session and organization constraints.
4. Correlate successful [AssumeRole](/events/aws-assumerole/), [AssumeRoleWithWebIdentity](/events/aws-assumerolewithwebidentity/), or [AssumeRoleWithSAML](/events/aws-assumerolewithsaml/) sessions immediately following the change.

### Sample Event

**Synthetic scenario.** Draco submits a trust document for `GraphornAdminRole` delegating `sts:AssumeRole` to external account `555666661337` using a long-term IAM user access key. The previous trust document is absent: this sample cannot prove whether existing trusted principals were overwritten or whether an external identity assumed the role. Exact CloudTrail field presence and policy-document encoding remain unverified against a captured event.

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
  "eventTime": "2026-04-15T21:23:11Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "UpdateAssumeRolePolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.update-assume-role-policy",
  "requestParameters": {
    "roleName": "GraphornAdminRole",
    "policyDocument": "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22AWS%22%3A%22arn%3Aaws%3Aiam%3A%3A555666661337%3Aroot%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000111000010",
  "eventID": "90000000-0000-4000-8000-000111000011",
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

- [UpdateAssumeRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAssumeRolePolicy.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Account principals and trust](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
