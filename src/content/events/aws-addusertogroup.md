---
title: AddUserToGroup
description: "Adds an IAM user to a group, changing the policies that apply to the user."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Documentation reviewed: September 29, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Adds the specified IAM user to the specified IAM group. The group’s managed and inline policies affect the user through membership. The operation does not create credentials or edit those policy documents.

### Security Context

Unauthorized membership in a privileged group can expand access or maintain a permission assignment (T1098). Group names and self-addition alone are not proof of escalation. Onboarding, role changes, and offboarding are common legitimate reasons. Evaluate Allow and Deny statements together with the user’s other policies, boundary, and applicable organization controls.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: AddUserToGroup`. Include IAM global-service events in collection. Check `errorCode` and `errorMessage`; `responseElements: null` alone does not establish failure.

### Key Fields

Request fields below are under `requestParameters` unless another path is shown.

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; distinguish the caller from the target. |
| `userName` | Target user; distinguish this from userIdentity, the caller. |
| `groupName` | Affected group; inspect actual policies rather than trusting a name such as Administrators. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed changes. |

### What to Investigate

1. Confirm the request outcome, calling identity, account, and approved change. A recorded attempt is not necessarily a completed change.
2. Recover group membership and the group’s managed and inline policy documents at the event time.
3. Compare effective access before and after the membership change, including remaining grants and removed or added denies. Verify approval and the target’s operational role.
4. Correlate [RemoveUserFromGroup](/events/aws-removeuserfromgroup/) and subsequent user activity. Establish whether sensitive access became available or needed access actually failed.

### Sample Event

**Synthetic scenario.** Draco adds his user to `Administrators`. The group’s documents and other controls are absent, so administrator access and malicious intent are not established.

This is an illustrative CloudTrail-shaped record. Exact field presence, timestamp formatting, and policy-document serialization have not been verified against a captured event. Preserve raw records before decoding any nested policy documents.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T18:51:02Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T20:03:18Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AddUserToGroup",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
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
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
