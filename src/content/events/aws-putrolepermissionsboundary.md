---
title: PutRolePermissionsBoundary
description: "Sets or replaces the permissions boundary on an IAM role, potentially changing effective access."
tactics:
  - privilege-escalation
  - impact
techniques:
  - T1548
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Sets a managed policy as the permissions boundary for the specified IAM role, replacing any existing boundary association. This is distinct from attaching that policy as a permissions policy.

### Security Context

An unauthorized boundary change can enable privilege escalation (`T1548`) when it replaces a restrictive boundary with a broader one on permissions granted elsewhere, or cause account access removal (`T1531`) when an attacker attaches an overly restrictive or deny-all boundary to an administrator or incident-response role to lock out defenders. Boundaries do not grant permissions themselves; other applicable controls and explicit denies still matter. Approved boundary maintenance is also normal. The T1548 and T1531 mappings are contextual to abuse of this control, not proof from the API name alone.

Evaluate resource-based grants separately: within the same account, direct grants to an IAM user ARN or role-session ARN can escape a boundary's implicit deny. Explicit denies still apply. Do not treat the boundary as an absolute limit on every grant path.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: PutRolePermissionsBoundary`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in your collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; a recorded attempt is not necessarily a completed change, and `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; compare with the target and approved automation. |
| `requestParameters.roleName` | Target IAM role, interpreted with the account identity. |
| `requestParameters.permissionsBoundary` | New managed-policy ARN; inspect its effective policy version, not just its name. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not proof of identity or malicious intent. |
| `errorCode`, `errorMessage` | Failed requests must be distinguished from successful changes. |

### What to Investigate

1. Confirm the outcome and match the caller, target, and timing to an approved change. Review failed attempts separately.
2. Recover the previous boundary and its policy document at the event time. Compare it with the replacement policy's effective version; a different ARN does not establish whether access expanded or contracted.
3. Compare effective access before and after the change using the target's grants, applicable SCPs, session policies, resource policies, and denies. Identify concrete newly allowed actions rather than assuming administrator access.
4. Correlate [DeleteRolePermissionsBoundary](/events/aws-deleterolepermissionsboundary/) and subsequent target activity. Inspect the role trust policy and actual role sessions. This operation does not change who can assume the role or issue credentials.

### Sample Event

**Synthetic scenario.** Hermione applies `BoundaryForServiceRoles` to `OccamyPipelineRole` using an MFA-authenticated temporary `IAMUser` session (`GetSessionToken`). The policy name alone does not prove this tightens access or is approved; compare the prior boundary, policy documents, and change record. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "ASIAHERMIONEEXAMPL23",
    "userName": "hermione",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T13:02:11Z",
        "mfaAuthenticated": "true"
      }
    }
  },
  "eventTime": "2026-04-15T13:24:46Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "PutRolePermissionsBoundary",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.put-role-permissions-boundary",
  "requestParameters": {
    "roleName": "OccamyPipelineRole",
    "permissionsBoundary": "arn:aws:iam::555123456789:policy/BoundaryForServiceRoles"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110010000",
  "eventID": "90000000-0000-4000-8000-000110010001",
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

- [PutRolePermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePermissionsBoundary.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1548](https://attack.mitre.org/techniques/T1548/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
