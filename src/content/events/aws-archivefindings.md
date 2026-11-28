---
title: ArchiveFindings
description: Archives specified GuardDuty findings in a regional detector.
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

`ArchiveFindings` marks the specified findings as archived. It changes finding status; it does not delete the detector or create a rule to suppress future matching findings.

### Security Context

Unauthorized archiving can remove findings from an active triage queue. Legitimate incident closure and false-positive handling also use this operation. `T1685` applies to deliberate impairment of defensive workflows, not every archive request.

Archived findings remain available for review. Manual archiving does not have the same delivery behavior as a suppression rule: EventBridge still receives notifications for manually archived findings and their subsequent occurrences. Do not assume that a SIEM has lost previously ingested evidence.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: guardduty.amazonaws.com` and `eventName: ArchiveFindings`. Search the relevant account and Region in Event history or retained management-event logs. The API audit record is separate from the findings it references.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.detectorId`, `awsRegion` | Identify the regional GuardDuty detector. |
| `requestParameters.findingIds` | Retrieve the actual findings via `GetFindings`; IDs alone do not reveal finding types or severity. |
| `userIdentity`, `recipientAccountId` | Identify the caller and account; check GuardDuty administrator/member relationships. |
| `eventTime`, `sourceIPAddress`, `userAgent`, `eventID`, `requestID` | Timeline, client context, and correlation identifiers. |
| `errorCode`, `errorMessage` | Identify rejected requests before assessing impact. |

### What to Investigate

1. Match the request to an approved case or automation run. In a multi-account setup, member accounts cannot archive their own findings; check the administrator context.
2. Retrieve each referenced finding and verify its archived status, affected resources, severity, and incident history.
3. Compare downstream notifications and retained copies with the SOC's actual queue filters. Establish whether archiving changed analyst visibility.
4. Correlate with [CreateFilter](/events/aws-createfilter/) to distinguish a one-time action from continuing suppression. Restore inappropriate archive decisions through the approved response process.

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) requests archiving three synthetic 32-character GuardDuty finding IDs. Their types, connection to the caller's activity, and effect on a SOC queue are not encoded in this request. Exact CloudTrail serialization of `requestParameters` and `responseElements` has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:14:52Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "ArchiveFindings",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.archive-findings",
  "requestParameters": {
    "detectorId": "60000000000040008000001010011010",
    "findingIds": [
      "fa0b00f1ca5cade666ec0badad0bada0",
      "fa0b00f1ca5cade666ec0badad0bada1",
      "fa0b00f1ca5cade666ec0badad0bada2"
    ]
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
    "clientProvidedHostHeader": "guardduty.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ArchiveFindings API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ArchiveFindings.html)
- [Viewing findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_working-with-findings.html)
- [EventBridge delivery behavior](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
