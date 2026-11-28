---
title: DisassociateMembers
description: Disassociates specified members from a regional GuardDuty administrator.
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

Removes the specified GuardDuty member associations. Disassociation does not itself disable an enabled member detector, but the former administrator loses access to the standalone account's findings. Invited-member details are retained until `DeleteMembers`.

### Security Context

Unauthorized removal can disrupt centralized oversight. Approved administration changes can produce the same event. With organization auto-enable set to `ALL`, disassociation is blocked while the account remains in the organization. This is not removal from AWS Organizations.

The T1685 mapping applies to deliberate defensive impairment; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: guardduty.amazonaws.com` and `eventName: DisassociateMembers`. Search regional Event history or your retained management-event collection; collection scope and retention determine the available evidence.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.detectorId` | Administrator detector for the relationship. |
| `requestParameters.accountIds` | Requested member accounts. |
| `responseElements.unprocessedAccounts` | Members that could not be processed and reasons. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the affected account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check rejection before inferring a completed change; `null` `responseElements` alone is not proof of success. |

### What to Investigate

1. Confirm approved ownership changes and organization settings; inspect errors and per-member failures.
2. Compare `GetMembers` or `ListMembers` relationship status with the previous inventory.
3. Verify each member's detector state and independent notification routes; assess actual central visibility loss.
4. Correlate with [StopMonitoringMembers](/events/aws-stopmonitoringmembers/) and [DeleteMembers](/events/aws-deletemembers/). Re-establish approved associations using the correct invitation or Organizations workflow.

### Sample Event

**Synthetic scenario.** An assumed role in account `555424242424` requests disassociation of member `555123456789`. The record does not demonstrate how the role was obtained, detector shutdown, or complete SOC blindness. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAORGACCESSORG00723:draco-pivot",
    "arn": "arn:aws:sts::555424242424:assumed-role/OrgAccessRole/draco-pivot",
    "accountId": "555424242424",
    "accessKeyId": "ASIADRACOPIVOTSES001",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAORGACCESSORG00723",
        "arn": "arn:aws:iam::555424242424:role/OrgAccessRole",
        "accountId": "555424242424",
        "userName": "OrgAccessRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T20:42:01Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T20:46:09Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "DisassociateMembers",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.disassociate-members",
  "requestParameters": {
    "detectorId": "0123456789abcdef0123456789abcdef",
    "accountIds": [
      "555123456789"
    ]
  },
  "responseElements": {
    "unprocessedAccounts": []
  },
  "requestID": "90000000-0000-4000-8000-000100110100",
  "eventID": "90000000-0000-4000-8000-000100110101",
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

- [DisassociateMembers API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateMembers.html)
- [Disassociation behavior](https://docs.aws.amazon.com/guardduty/latest/ug/disassociate-remove-member-account-from-admin.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
