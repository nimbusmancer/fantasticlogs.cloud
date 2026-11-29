---
title: DisableSecurityHub
description: "Disables AWS Security Hub in the calling account and Region, stopping CSPM checks and centralized finding aggregation."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - SecurityHub
tags: ["AWS", "SecurityHub"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Disables AWS Security Hub in the calling account and Region, stopping security standard control evaluations, product integrations (such as GuardDuty, Inspector, and Macie finding ingestion), and EventBridge/SIEM forwarding of Security Hub findings. Member accounts centrally managed by a Security Hub delegated administrator using central configuration cannot disable Security Hub locally.

### Security Context

Disabling Security Hub blinds posture checks and centralized alerting pipelines built on Security Hub findings (T1685 — Disable or Modify Tools). Disabling Security Hub does **not** automatically disable underlying services such as CloudTrail, GuardDuty, or AWS Config, though attackers often disable multiple detection controls in sequence. Decommissioning unused Regions or accounts can legitimately invoke this API, so verify against change approvals immediately.

### Log Source

AWS CloudTrail management event with `eventSource: securityhub.amazonaws.com` and `eventName: DisableSecurityHub`. Search regional management-event trails across all enabled Regions; check `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `awsRegion`, `recipientAccountId` | Account and Region where Security Hub was disabled (this API takes no request parameters). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `requestID`, `eventID` | Timeline and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` (central configuration or SCP blocks) from successful disablement. |

### What to Investigate

1. Confirm authorization immediately and verify current status via `DescribeHub` across all Regions.
2. Check for companion Security Hub tampering ([BatchUpdateFindings](/events/aws-batchupdatefindings/), `DeleteInsight`, `DisassociateFromAdministratorAccount`, `DisableSecurityHubV2`) and cross-service defense impairment ([DeleteDetector](/events/aws-deletedetector/), [StopLogging](/events/aws-stoplogging/), [StopConfigurationRecorder](/events/aws-stopconfigurationrecorder/), [DeleteAlarms](/events/aws-deletealarms/)).
3. Trace the caller's preceding [AssumeRole](/events/aws-assumerole/) or authentication session and inspect all API calls made during the disabled interval.
4. Re-enable Security Hub (`EnableSecurityHub`) and confirm CIS/FSBP standards, product integrations, and SIEM EventBridge routing resume.

### Sample Event

**Synthetic scenario.** Draco disables AWS Security Hub in `us-east-1` using a long-term IAM user access key. This does not independently disable GuardDuty or CloudTrail. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:05:19Z",
  "eventSource": "securityhub.amazonaws.com",
  "eventName": "DisableSecurityHub",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/securityhub.disable-security-hub",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000290",
  "eventID": "90000000-0000-4000-8000-000200000291",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "securityhub.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DisableSecurityHub API](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_DisableSecurityHub.html)
- [AWS Security Hub CloudTrail logging](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cloudtrail-logs.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
