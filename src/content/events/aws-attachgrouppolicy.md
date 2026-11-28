---
title: AttachGroupPolicy
description: "Attaches a managed permissions policy to an IAM group."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Attaches a managed permissions policy to an IAM group. The attachment references an existing managed policy; its effective default version determines the policy content.

### Security Context

An adversary could use this change to expand access for group members or maintain an unauthorized permission assignment (`T1098.003`). Normal provisioning and approved access changes use the same API. The event alone does not establish intent or continued authentication capability.

Effective access depends on the combined policy evaluation, including applicable boundaries, organization controls, session policies, and explicit denies. A broad Allow does not override these restrictions. Check historical group membership; the caller is not necessarily a member, and affected users can have different effective permissions.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: AttachGroupPolicy`. IAM is a global service logged in `us-east-1`; include IAM global-service events in your collection. Check `errorCode` and `errorMessage`; a recorded attempt is not necessarily a completed change, and `responseElements: null` is normal on success.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential/session context; compare with the target and approved automation. |
| `requestParameters.groupName` | Target IAM group, interpreted with the account identity. |
| `requestParameters.policyArn` | Managed policy attached; retrieve its default version and event-time history. |
| `eventTime`, `recipientAccountId`, `requestID`, `eventID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not proof of identity or malicious intent. |
| `errorCode`, `errorMessage` | Failed requests must be distinguished from successful changes. |

### What to Investigate

1. Confirm the outcome and match the caller, target, and timing to an approved change. Review failed attempts separately.
2. Retrieve the managed policy document and the default version effective at the time. Check earlier attachments and subsequent policy-version changes.
3. Check historical group membership; the caller is not necessarily a member, and affected users can have different effective permissions. Evaluate the resulting access with other applicable policies; confirm whether any sensitive permission actually became usable.
4. Correlate [PutGroupPolicy](/events/aws-putgrouppolicy/) and [AddUserToGroup](/events/aws-addusertogroup/) with subsequent API use by the affected identities. Separate persistence of the permission assignment from persistence of usable attacker credentials.

### Sample Event

**Synthetic suspicious scenario.** An IAM user (`draco`) attaches `AdministratorAccess` to `Developers`. The sample does not establish approval status, prior group membership, or successful use of expanded access. Exact CloudTrail field presence has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:36:14Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AttachGroupPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.attach-group-policy",
  "requestParameters": {
    "groupName": "Developers",
    "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000001110010",
  "eventID": "90000000-0000-4000-8000-000001110011",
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

- [AttachGroupPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachGroupPolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
