---
title: RemoveUserFromGroup
description: "Removes an IAM user from a group, changing the policies that apply to the user."
tactics:
  - impact
techniques:
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Documentation reviewed: September 29, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Removes the specified IAM user from the specified IAM group. The group’s managed and inline policies affect the user through membership. The operation does not create credentials or edit those policy documents.

### Security Context

Removing a responder’s needed permissions can hinder access (T1531), but other grants may preserve it. Removing a group containing an explicit Deny can instead increase effective access; assess the actual policy change. Onboarding, role changes, and offboarding are common legitimate reasons. Evaluate Allow and Deny statements together with the user’s other policies, boundary, and applicable organization controls.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: RemoveUserFromGroup`. Include IAM global-service events in collection. Check `errorCode` and `errorMessage`; `responseElements: null` alone does not establish failure.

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
4. Correlate [AddUserToGroup](/events/aws-addusertogroup/) and subsequent user activity. Establish whether sensitive access became available or needed access actually failed.

### Sample Event

**Synthetic scenario.** Draco removes `hermione` from `Administrators`. The event does not establish her on-call status, an active incident, or the loss of all administrative access.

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
  "eventTime": "2026-04-15T22:41:07Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "RemoveUserFromGroup",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "groupName": "Administrators",
    "userName": "hermione"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000001101010",
  "eventID": "90000000-0000-4000-8000-000001101011",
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

- [RemoveUserFromGroup API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RemoveUserFromGroup.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
