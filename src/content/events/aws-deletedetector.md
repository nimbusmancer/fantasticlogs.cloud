---
title: DeleteDetector
description: Deletes a regional GuardDuty detector, disabling GuardDuty for that account and Region.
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

Deletes the specified regional GuardDuty detector, disabling GuardDuty in that account and Region and discarding its active findings and detector settings. It does not affect other Regions or independent security tools.

### Security Context

An attacker may delete a detector to disable threat detection (`T1685`), while account decommissioning produces the same event. Unlike suspending via `UpdateDetector`, deleting discards existing findings permanently unless previously exported to S3/Security Hub/SIEM. In multi-account setups, member accounts must be disassociated or deleted first.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: guardduty.amazonaws.com` and `eventName: DeleteDetector`. Deleting a GuardDuty detector does not disable CloudTrail.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.detectorId` | Deleted regional GuardDuty detector ID. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the Region, account, and correlation identifiers. |
| `userIdentity` | Caller and credential/session context. |
| `eventTime`, `sourceIPAddress`, `userAgent` | Correlate with change tickets and adjacent caller activity. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from completed deletion (`responseElements: null` is normal on success). |

### What to Investigate

1. Check authorization and request errors; verify state via `ListDetectors` in the affected Region.
2. Check other AWS Regions independently and review member/administrator relationships.
3. Preserve previously exported findings from S3, Security Hub, or SIEM and correlate with [UpdateDetector](/events/aws-updatedetector/), [DisassociateMembers](/events/aws-disassociatemembers/), and [StopLogging](/events/aws-stoplogging/).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) deletes a GuardDuty detector in `us-east-1`. Prior detector settings and protection status in other Regions are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:18:54Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "DeleteDetector",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.delete-detector",
  "requestParameters": {
    "detectorId": "0123456789abcdef0123456789abcdef"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011011100",
  "eventID": "90000000-0000-4000-8000-000011011101",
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

- [DeleteDetector API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteDetector.html)
- [Suspending or disabling GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_suspend-disable.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
