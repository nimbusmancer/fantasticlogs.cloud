---
title: AddUserToGroup
description: "Adds an IAM user to a group, changing the policies that apply to the user."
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

Adds the specified IAM user to the specified IAM group. The group’s managed and inline policies affect the user through membership. The operation does not create credentials or edit those policy documents.

### Security Context

Unauthorized membership in a privileged group can expand access or maintain an unauthorized permission assignment (`T1098.003`). Group names and self-addition alone are not proof of escalation. Onboarding, role changes, and offboarding are common legitimate reasons. Evaluate Allow and Deny statements together with the user’s other policies, permissions boundary, and applicable organization controls.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: AddUserToGroup`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Check `errorCode` and `errorMessage`; `responseElements: null` is normal on success and does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential/session context; distinguish the caller from the target user. |
| `requestParameters.userName` | Target user added to the group; distinguish this from `userIdentity.userName`. |
| `requestParameters.groupName` | Affected group; inspect actual attached/inline policies rather than trusting a name such as `Administrators`. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed changes. |

### What to Investigate

1. Confirm the request outcome, calling identity, account, and approved change. A recorded attempt is not necessarily a completed change.
2. Recover group membership and the group’s managed and inline policy documents at the event time.
3. Compare effective access before and after the membership change, including remaining grants and removed or added denies. Verify approval and the target’s operational role.
4. Correlate [RemoveUserFromGroup](/events/aws-removeuserfromgroup/) and subsequent user activity. Establish whether sensitive access became available or needed access actually failed.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) adds himself to `Administrators`. The group’s policies and organization controls are absent from this event, so effective administrator access and malicious intent are not established by the record alone. Exact CloudTrail field presence has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:03:18Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AddUserToGroup",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.add-user-to-group",
  "requestParameters": {
    "groupName": "Administrators",
    "userName": "draco"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000001101000",
  "eventID": "90000000-0000-4000-8000-000001101001",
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

- [AddUserToGroup API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AddUserToGroup.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
