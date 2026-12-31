---
title: PutRolePolicy
description: "Adds or replaces a named inline permissions policy on an IAM role."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Adds or replaces a named inline permissions policy on an IAM role. Updating an existing policy name replaces its document. It does not create a managed policy or edit a permissions boundary. Role trust is separate and is changed through `UpdateAssumeRolePolicy`.

### Security Context

An adversary could use this change to expand access for the target role or maintain an unauthorized permission assignment (contextual T1098.003). Normal provisioning and approved access changes use the same API; the event alone does not establish intent or continued authentication capability.

Effective access depends on the combined policy evaluation, including applicable boundaries, organization controls, session policies, and explicit denies. A broad `Allow` does not override these restrictions. Inspect the role trust policy and actual role sessions; this operation does not change who can assume the role or issue credentials.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: PutRolePolicy`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in your collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; a recorded attempt is not necessarily a completed change, and `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; compare with the target role and approved automation. |
| `requestParameters.roleName` | Target IAM role, interpreted with the account identity. |
| `requestParameters.policyName` | Inline policy name scoped to this role; compare the previous inline document. |
| `requestParameters.policyDocument` | Submitted inline policy serialized as a JSON-escaped plain JSON string (unlike IAM read/create responses that URL-encode policy documents); parse the JSON string before comparing statements. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not proof of identity or malicious intent. |
| `errorCode`, `errorMessage` | Failed requests must be distinguished from successful changes. |

### What to Investigate

1. Confirm the outcome and match the caller, target role, and timing to an approved change. Review failed attempts separately.
2. Compare the submitted inline document with the prior document, including `Allow`, `Deny`, conditions, actions, and resources. An update can remove a restriction as well as add a grant.
3. Inspect the role trust policy ([UpdateAssumeRolePolicy](/events/aws-updateassumerolepolicy/)) and actual role sessions. Evaluate the resulting access with other applicable policies.
4. Correlate [AttachRolePolicy](/events/aws-attachrolepolicy/), [DeleteRolePolicy](/events/aws-deleterolepolicy/), and subsequent API use by the role's sessions.

### Sample Event

**Synthetic scenario.** Draco submits an inline wildcard `Allow` policy to `OccamyPipelineRole` using a long-term IAM user access key. As in real AWS CloudTrail `PutRolePolicy` records, `requestParameters.policyDocument` is serialized as a JSON-escaped plain JSON string. The sample does not establish approval status, prior permissions, or successful use of expanded access. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:21:33Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "PutRolePolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.put-role-policy",
  "requestParameters": {
    "roleName": "OccamyPipelineRole",
    "policyName": "draco-backdoor-policy",
    "policyDocument": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110010010",
  "eventID": "90000000-0000-4000-8000-000110010011",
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

- [PutRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
