---
title: DisassociateFromAdministratorAccount
description: "Disassociates an Amazon GuardDuty member account from its delegated GuardDuty administrator account, severing centralized threat-detection visibility."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Invokes `guardduty:DisassociateFromAdministratorAccount` from a GuardDuty member account, detaching its regional GuardDuty detector (`detectorId`) from the central delegated GuardDuty administrator account. This is the current, non-deprecated replacement for `DisassociateFromMasterAccount`. Once disassociated, findings generated in the member account stop aggregating to the security-operations administrator account, and the member gains local control to disable or delete its detector.

### Security Context

Detaching a compromised AWS account from the central GuardDuty administrator blinds the SOC's multi-account threat-detection dashboard (`T1685`) before follow-on credential abuse, cryptomining, or data exfiltration. Member-initiated disassociation applies only to **invitation-based** GuardDuty member accounts (AWS Organizations-managed member accounts cannot self-disassociate and must be managed from the delegated GuardDuty administrator account). For invitation-linked accounts lacking an SCP guardrail, central visibility can be severed in a single API call, making any unscheduled occurrence in a production member account a high-severity incident indicator.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: guardduty.amazonaws.com` and `eventName: DisassociateFromAdministratorAccount`. Monitor both `DisassociateFromAdministratorAccount` and legacy `DisassociateFromMasterAccount` across all enabled AWS Regions.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Current GuardDuty member detachment API (`DisassociateFromAdministratorAccount`). |
| `requestParameters.detectorId` | 32-character hexadecimal GuardDuty detector ID detached from centralized monitoring. |
| `userIdentity.arn` | IAM principal severing central GuardDuty visibility; verify against authorized security-engineering roles. |
| `awsRegion` | Specific AWS Region affected (GuardDuty detectors are regional; watch for multi-Region loops). |
| `sourceIPAddress` | Source IP issuing the disassociation; correlate with `userAgent`. |
| `recipientAccountId` | Member AWS account now isolated from the central GuardDuty administrator. |

### What to Investigate

1. Check immediately for multi-Region sweeps of `DisassociateFromAdministratorAccount` and legacy [DisassociateFromMasterAccount](/events/aws-disassociatefrommasteraccount/) across all Regions in `recipientAccountId`.
2. Correlate companion GuardDuty and detection tampering: [DeleteDetector](/events/aws-deletedetector/), [UpdateDetector](/events/aws-updatedetector/), [CreateFilter](/events/aws-createfilter/), [ArchiveFindings](/events/aws-archivefindings/), [DisableSecurityHub](/events/aws-disablesecurityhub/), or [StopLogging](/events/aws-stoplogging/).
3. Verify whether an AWS Organizations SCP blocking `guardduty:Disassociate*` / `guardduty:Delete*` was bypassed or altered via [DetachPolicy](/events/aws-detachpolicy/) or [UpdatePolicy](/events/aws-updatepolicy/).
4. Re-associate the member detector from the delegated GuardDuty administrator account and inspect all local findings generated during the blind window.

### Sample Event

**Synthetic scenario.** Draco disassociates the `us-east-1` GuardDuty detector (`a1b2c3d4e5f60718293a4b5c6d7e8f90`) in account `555123456789` from its central administrator account via AWS CLI. Exact CloudTrail serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:30:05Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "DisassociateFromAdministratorAccount",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.disassociate-from-administrator-account",
  "requestParameters": {
    "detectorId": "a1b2c3d4e5f60718293a4b5c6d7e8f90"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000041",
  "eventID": "90000000-0000-4000-8000-000300000042",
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

- [Amazon GuardDuty API: DisassociateFromAdministratorAccount](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateFromAdministratorAccount.html)
- [Logging Amazon GuardDuty API calls with AWS CloudTrail](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
