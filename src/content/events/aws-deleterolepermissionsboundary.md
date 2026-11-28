---
title: DeleteRolePermissionsBoundary
description: "Removes the permissions boundary on an IAM role, potentially changing effective access."
tactics:
  - privilege-escalation
techniques:
  - T1548
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Removes the boundary association from the specified IAM role; it does not delete the managed policy used as the boundary.

### Security Context

An unauthorized boundary change can enable privilege escalation when it removes restrictions on permissions granted elsewhere. Boundaries do not grant permissions themselves; other applicable controls and explicit denies still matter. Approved boundary maintenance is also normal. The T1548 mapping is contextual to abuse of this elevation control, not proof from the API name alone.

Evaluate resource-based grants separately: within the same account, direct grants to an IAM user ARN or role-session ARN can escape a boundary's implicit deny. Explicit denies still apply. Do not treat the boundary as an absolute limit on every grant path.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DeleteRolePermissionsBoundary`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in your collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; a recorded attempt is not necessarily a completed change, and `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; compare with the target and approved automation. |
| `requestParameters.roleName` | Target IAM role, interpreted with the account identity. |
| Prior boundary | Not supplied in this request; recover its ARN and policy version from historical configuration or earlier events. |
| `eventTime`, `recipientAccountId`, `requestID`, `eventID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not proof of identity or malicious intent. |
| `errorCode`, `errorMessage` | Failed requests must be distinguished from successful changes. |

### What to Investigate

1. Confirm the outcome and match the caller, target, and timing to an approved change. Review failed attempts separately.
2. Recover the previous boundary and its policy document at the event time. Confirm that the association was removed; the underlying managed policy can remain attached elsewhere.
3. Compare effective access before and after the change using the target's grants, applicable SCPs, session policies, resource policies, and denies. Identify concrete newly allowed actions rather than assuming administrator access.
4. Correlate [PutRolePermissionsBoundary](/events/aws-putrolepermissionsboundary/) and subsequent target activity. Inspect the role trust policy and actual role sessions. This operation does not change who can assume the role or issue credentials.

### Sample Event

**Synthetic scenario.** Draco removes the permissions boundary from `OccamyPipelineRole` using a long-term IAM user access key. The record contains neither the previous boundary nor the target's remaining grants; privilege escalation requires those additional facts. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:38:11Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteRolePermissionsBoundary",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-role-permissions-boundary",
  "requestParameters": {
    "roleName": "OccamyPipelineRole"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011110110",
  "eventID": "90000000-0000-4000-8000-000011110111",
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

- [DeleteRolePermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePermissionsBoundary.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1548](https://attack.mitre.org/techniques/T1548/)
