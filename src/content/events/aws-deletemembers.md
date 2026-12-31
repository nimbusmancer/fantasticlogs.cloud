---
title: DeleteMembers
description: Deletes GuardDuty member records from an administrator’s regional detector.
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes specified GuardDuty member account records from an administrator's regional detector. Members must be disassociated first; this operation removes the membership record without deleting the member AWS accounts or their detectors.

### Security Context

Unauthorized member removal obscures central GuardDuty inventory and follows disassociation (`T1685`), while routine account offboarding uses the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: guardduty.amazonaws.com` and `eventName: DeleteMembers` in the GuardDuty administrator account and Region.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.detectorId` | GuardDuty administrator detector ID. |
| `requestParameters.accountIds` | Member account IDs removed from central inventory. |
| `responseElements.unprocessedAccounts` | Per-account failures when partially unsuccessful. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and assumed-role session context. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Region, administrator account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Top-level request errors. |

### What to Investigate

1. Check authorization, top-level errors, and `responseElements.unprocessedAccounts`.
2. Correlate preceding [DisassociateMembers](/events/aws-disassociatemembers/), [DisassociateFromAdministratorAccount](/events/aws-disassociatefromadministratoraccount/) (or the deprecated legacy [DisassociateFromMasterAccount](/events/aws-disassociatefrommasteraccount/)), and [StopMonitoringMembers](/events/aws-stopmonitoringmembers/) events.
3. Verify GuardDuty status inside each removed member account independently.

### Sample Event

**Synthetic impairment scenario.** An assumed role (`GraphornAdminRole`) in the GuardDuty administrator account (`555424242424`) removes two already-disassociated member account records. Exact CloudTrail serialization has not been verified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAGRAPHORNADMINRO23:draco-session",
    "arn": "arn:aws:sts::555424242424:assumed-role/GraphornAdminRole/draco-session",
    "accountId": "555424242424",
    "accessKeyId": "ASIAGRAPHORNSESSON23",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAGRAPHORNADMINRO23",
        "arn": "arn:aws:iam::555424242424:role/GraphornAdminRole",
        "accountId": "555424242424",
        "userName": "GraphornAdminRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T19:30:11Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:48:22Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "DeleteMembers",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.delete-members",
  "requestParameters": {
    "detectorId": "0123456789abcdef0123456789abcdef",
    "accountIds": [
      "555123456789",
      "555098765432"
    ]
  },
  "responseElements": {
    "unprocessedAccounts": []
  },
  "requestID": "90000000-0000-4000-8000-000011101100",
  "eventID": "90000000-0000-4000-8000-000011101101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555424242424",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "guardduty.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteMembers API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteMembers.html)
- [Administrator/member relationships](https://docs.aws.amazon.com/guardduty/latest/ug/administrator_member_relationships.html)
- [CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
