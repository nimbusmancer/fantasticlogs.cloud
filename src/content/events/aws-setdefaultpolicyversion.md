---
title: SetDefaultPolicyVersion
description: "Selects an existing customer-managed IAM policy version as the operative version."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Selects an existing version of a customer-managed IAM policy as its default operative version. It does not submit a new policy document. Every identity (users, groups, roles) where the policy is attached — as well as permissions boundaries referencing it — is affected without a new attachment event.

### Security Context

An attacker could revert to an older, more permissive policy version or activate a pre-staged version to escalate or maintain access (contextual T1098.003). Version numbers alone reveal neither privilege level nor intent; approved rollbacks use the same API. Recover both the prior default and selected policy documents before asserting privilege escalation.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: SetDefaultPolicyVersion`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; distinguish the caller from affected identities. |
| `requestParameters.policyArn` | Customer-managed policy whose operative version changed. |
| `requestParameters.versionId` | Selected existing version (for example, `v1`); its document is absent from this event. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed version switches. |

### What to Investigate

1. Confirm the request outcome, calling identity, account, and approved change. A recorded attempt is not necessarily a completed change.
2. Recover both the previously default and newly selected version documents (`GetPolicyVersion` or configuration history) and compare complete statements.
3. Enumerate all attached users, groups, roles, and boundary references (`ListEntitiesForPolicy`). Evaluate effective permissions against all applicable controls.
4. Correlate [CreatePolicyVersion](/events/aws-createpolicyversion/) and subsequent API activity by affected principals.

### Sample Event

**Synthetic scenario.** Draco sets `v1` as the default version of `OccamyPipelinePolicy` using a long-term IAM user access key. The sample does not establish which version was previously active, what `v1` allows, or which roles attach the policy. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:31:09Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "SetDefaultPolicyVersion",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.set-default-policy-version",
  "requestParameters": {
    "policyArn": "arn:aws:iam::555123456789:policy/OccamyPipelinePolicy",
    "versionId": "v1"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110101100",
  "eventID": "90000000-0000-4000-8000-000110101101",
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

- [SetDefaultPolicyVersion API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SetDefaultPolicyVersion.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Managed policy versioning](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
