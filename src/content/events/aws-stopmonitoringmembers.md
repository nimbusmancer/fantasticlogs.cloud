---
title: StopMonitoringMembers
description: Suspends GuardDuty monitoring for specified member accounts in a Region.
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Suspends GuardDuty monitoring for the specified member accounts. This stops monitoring and new findings for those members, rather than merely stopping central aggregation. Existing findings remain, and the accounts stay associated. Malware Protection for S3 configurations are not affected by this suspension.

### Security Context

Unauthorized suspension can create a detection gap; approved account maintenance can also explain it. Organization auto-enable set to `ALL` prevents this operation. Assess each requested member separately and check other Regions independently.

The T1685 mapping applies to deliberate defensive impairment; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: guardduty.amazonaws.com` and `eventName: StopMonitoringMembers`. Search regional Event history or your retained management-event collection; collection scope and retention determine the available evidence.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.detectorId` | Administrator detector, not a member detector. |
| `requestParameters.accountIds` | Member accounts requested for suspension. |
| `responseElements.unprocessedAccounts` | Per-account failures and reasons, when recorded. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the administrator account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check rejection before inferring a completed change; `null` `responseElements` alone is not proof of success. |

### What to Investigate

1. Confirm authorization and organization settings. Inspect both top-level errors and `unprocessedAccounts`.
2. Check member relationship and monitoring status through `GetMembers` or `ListMembers`; do not equate an existing detector with active monitoring.
3. Establish the affected interval and inspect retained findings and independent evidence for each member.
4. Correlate with [DisassociateMembers](/events/aws-disassociatemembers/) and [DeleteMembers](/events/aws-deletemembers/). Verify monitoring resumes after an approved `StartMonitoringMembers` operation.

### Sample Event

**Synthetic scenario.** An assumed role session in administrator account `555424242424` requests suspension for member `555123456789`. The empty `unprocessedAccounts` list illustrates a processed request, not proof of the prior monitoring state or later restoration. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAERUMPENTIRR000623:draco-ir-session",
    "arn": "arn:aws:sts::555424242424:assumed-role/IncidentResponseRole/draco-ir-session",
    "accountId": "555424242424",
    "accessKeyId": "ASIAERUMPENTIRSESS01",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAERUMPENTIRR000623",
        "arn": "arn:aws:iam::555424242424:role/IncidentResponseRole",
        "accountId": "555424242424",
        "userName": "IncidentResponseRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T20:55:00Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T21:08:36Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "StopMonitoringMembers",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.stop-monitoring-members",
  "requestParameters": {
    "detectorId": "0123456789abcdef0123456789abcdef",
    "accountIds": [
      "555123456789"
    ]
  },
  "responseElements": {
    "unprocessedAccounts": []
  },
  "requestID": "90000000-0000-4000-8000-000110111100",
  "eventID": "90000000-0000-4000-8000-000110111101",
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

- [StopMonitoringMembers API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_StopMonitoringMembers.html)
- [Suspending member monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/suspending-guardduty-member-account-from-admin.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
