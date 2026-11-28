---
title: CreateFilter
description: Creates a GuardDuty finding filter, optionally with an automatic archive action.
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; GuardDuty filter criterion serialization awaits lab capture."
---

### Event

`CreateFilter` creates a filter for a regional GuardDuty detector. The `action` defaults to `NOOP`; `ARCHIVE` creates a suppression rule that automatically archives new matching findings. Creating a saved filter does not by itself establish suppression.

### Security Context

An unauthorized `ARCHIVE` rule can blind alert pipelines (`T1685`), while approved tuning for known benign scanners uses the same API. Inspect `action` and `findingCriteria` before assessing impact.

Suppression rules still generate and retain matching findings as archived for 90 days, but suppressed findings are **not** delivered to Security Hub, S3, Detective, or EventBridge and are excluded as signals for Extended Threat Detection—differing sharply from manual `ArchiveFindings`.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: guardduty.amazonaws.com` and `eventName: CreateFilter`. Review management-event collection for the affected account and Region independently of the GuardDuty finding-delivery integrations the rule may silence.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.detectorId`, `awsRegion` | Scope the regional GuardDuty detector. |
| `requestParameters.name`, `responseElements.name` | Identify the created filter name, when returned. |
| `requestParameters.action` | Distinguish `ARCHIVE` (suppression) from `NOOP` (saved view only). |
| `requestParameters.findingCriteria` | Determine exactly which finding fields and values match. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `eventID`, `requestID` | Attribute creation and correlate related activity. |
| `errorCode`, `errorMessage` | Check whether the request was rejected. |

### What to Investigate

1. Confirm approval and inspect errors. Retrieve the stored filter with `GetFilter` to verify its current action and criteria.
2. Compare the rule with real finding schemas. An AWS API caller-IP criterion does not match every finding that mentions the same IP in another field.
3. Review matching archived findings and downstream gaps. In multi-account environments, check the administrator's suppression rules and affected member findings.
4. Correlate with [ArchiveFindings](/events/aws-archivefindings/) and [UpdateDetector](/events/aws-updatedetector/). Review later filter changes or deletion and handle any suppressed incidents through the response process.

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) creates an `ARCHIVE` suppression rule matching caller IP `203.0.113.66` on `service.action.awsApiCallAction.remoteIpDetails.ipAddressV4`. Exact GuardDuty `findingCriteria` serialization (`equals` vs. `eq`) has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T22:31:09Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "CreateFilter",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.create-filter",
  "requestParameters": {
    "detectorId": "60000000000040008000001010011010",
    "name": "incident-response-noise-filter",
    "description": "Auto-archive findings tied to internal network testing.",
    "action": "ARCHIVE",
    "rank": 1,
    "findingCriteria": {
      "criterion": {
        "service.action.awsApiCallAction.remoteIpDetails.ipAddressV4": {
          "equals": [
            "203.0.113.66"
          ]
        }
      }
    }
  },
  "responseElements": {
    "name": "incident-response-noise-filter"
  },
  "requestID": "90000000-0000-4000-8000-000010000110",
  "eventID": "90000000-0000-4000-8000-000010000111",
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

- [CreateFilter API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateFilter.html)
- [Suppression rules](https://docs.aws.amazon.com/guardduty/latest/ug/findings_suppression-rule.html)
- [Creating suppression rules](https://docs.aws.amazon.com/guardduty/latest/ug/create-suppression-rules-guardduty.html)
- [EventBridge delivery behavior](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
