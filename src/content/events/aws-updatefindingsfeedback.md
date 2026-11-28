---
title: UpdateFindingsFeedback
description: "Marks specified GuardDuty findings as useful or not useful."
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

Submits `USEFUL` or `NOT_USEFUL` feedback and optional comments for specified GuardDuty findings associated with a detector. It does **not** archive findings (`ArchiveFindings`) or create an auto-archive suppression filter (`CreateFilter`). Treat finding visibility and archive state separately from feedback labels.

### Security Context

Normal SOC analyst triage routinely invokes this API. An adversary with GuardDuty permissions may mark active compromise alerts `NOT_USEFUL` (often with fabricated pentest or false-positive comments) alongside archiving or filter creation to mislead analysts and impair detection response (contextual T1685). Feedback alone does not disable detection or suppress future findings, so correlate with caller authorization and corroborating GuardDuty changes before concluding malicious impairment.

### Log Source

CloudTrail management event with `eventSource: guardduty.amazonaws.com` and `eventName: UpdateFindingsFeedback`. Check `errorCode`, `errorMessage`, and the referenced findings' details and archive state; `responseElements: null` does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.detectorId`, `requestParameters.findingIds` | Regional detector and affected finding IDs; retrieve the actual findings (`GetFindings`). |
| `requestParameters.feedback`, `requestParameters.comments` | Submitted feedback (`NOT_USEFUL` vs. `USEFUL`) and caller-supplied comment text (not proof of authorization). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; verify whether the caller is an authorized security analyst. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, GuardDuty Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied feedback attempts from recorded submissions. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target findings, and timing with approved SOC triage workflows.
2. Retrieve the referenced `findingIds` via `GetFindings` to inspect whether the findings directly implicate the calling principal or source IP.
3. Correlate nearby [ArchiveFindings](/events/aws-archivefindings/), [CreateFilter](/events/aws-createfilter/), [UpdateDetector](/events/aws-updatedetector/), or [DeleteDetector](/events/aws-deletedetector/) calls.
4. Verify any claimed penetration test or false-positive rationale out of band; never trust caller-supplied `comments` alone.

### Sample Event

**Synthetic scenario.** Draco labels two fictional GuardDuty finding IDs `NOT_USEFUL` with a comment claiming an internal pentest, using a long-term IAM user access key. The record does not establish the findings' types, whether they implicated Draco, or whether a pentest was authorized. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:36:50Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "UpdateFindingsFeedback",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.update-findings-feedback",
  "requestParameters": {
    "detectorId": "0123456789abcdef0123456789abcdef",
    "findingIds": [
      "f2c0a4d4e5b6a7c8d9e0f1a2b3c4d5e6",
      "a3d1b5e5f6c7b8d9e0f1a2b3c4d5e6f7"
    ],
    "feedback": "NOT_USEFUL",
    "comments": "false positive — internal pentest"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000111001000",
  "eventID": "90000000-0000-4000-8000-000111001001",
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

- [UpdateFindingsFeedback API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateFindingsFeedback.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
