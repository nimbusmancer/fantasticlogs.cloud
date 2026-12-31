---
title: BatchUpdateFindings
description: "Bulk-updates AWS Security Hub finding workflow statuses, severities, or notes—enabling mass suppression of active GuardDuty, Inspector, and CSPM alerts."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - SecurityHub
tags: ["AWS", "SecurityHub"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; BatchUpdateFindings PascalCase serialization aligns with AWS Security Hub CloudTrail docs and awaits lab capture."
---

### Event

Updates up to 100 AWS Security Hub findings in a single API call (`securityhub:BatchUpdateFindings`), allowing callers to change `Workflow.Status` (for example, to `SUPPRESSED` or `RESOLVED`), downgrade `Severity.Label` to `INFORMATIONAL`, or attach arbitrary `Note.Text` explanations across findings aggregated from GuardDuty, IAM Access Analyzer, Inspector, Macie, and Security Hub standards. In Security Hub V2 (OCSF), the counterpart operation is `BatchUpdateFindingsV2` (updating findings via `FindingIdentifiers[].{CloudAccountUid, FindingInfoUid, MetadataProductUid}` and `StatusId`/`SeverityId`).

### Security Context

Suppressing Security Hub findings in bulk (`Workflow.Status: "SUPPRESSED"` or `"RESOLVED"`) is a stealthier alert-evasion technique than calling `DisableSecurityHub` (`T1685`), because Security Hub remains visibly enabled and healthy while active intrusion alerts vanish from SOC queues. Attackers with `AWSSecurityHubFullAccess` or broad `AdministratorAccess` can suppress GuardDuty or IAM-abuse findings targeting their own compromised principals or IPs. SOC analysts and SOAR automation pipelines legitimately call `BatchUpdateFindings` to close triaged tickets, so alert on unexpected callers, high-severity GuardDuty/IAM findings marked `SUPPRESSED` without a ticket reference, or rapid bulk suppression outside SOAR roles.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: securityhub.amazonaws.com` and `eventName: BatchUpdateFindings`. Security Hub REST-JSON API calls preserve **PascalCase** JSON keys in raw CloudTrail (`requestParameters.Workflow.Status`, `requestParameters.FindingIdentifiers[]`, `requestParameters.Severity`, `requestParameters.Note.Text`, and `responseElements.ProcessedFindings`/`UnprocessedFindings`), though downstream SIEM pipelines may normalize field casing. Also monitor `BatchUpdateFindingsV2` in accounts using Security Hub V2 (OCSF).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.Workflow.Status` | New finding state (`SUPPRESSED` or `RESOLVED` are high-risk when applied to active security threats). |
| `requestParameters.FindingIdentifiers` | Array of exact finding `Id` and `ProductArn` values (for example, GuardDuty or Security Hub) being silenced. |
| `requestParameters.Note.Text`, `requestParameters.Note.UpdatedBy` | Analyst/attacker note attached to the suppression; missing or generic justifications warrant review. |
| `userIdentity.arn` | Principal suppressing findings; verify against approved SOAR automation or SOC analyst roles. |
| `sourceIPAddress` | Source IP submitting the batch update; correlate with `userAgent`. |
| `responseElements.ProcessedFindings`, `responseElements.UnprocessedFindings` | Confirms which finding IDs were actually updated versus rejected. |

### What to Investigate

1. Retrieve each finding in `requestParameters.FindingIdentifiers` inside Security Hub (`GetFindings`) to inspect the original alert title, severity, and affected AWS resources—especially any `ProductArn` from GuardDuty, Macie, or Access Analyzer.
2. Verify whether `userIdentity.arn` is an authorized SOC analyst or ticketing/SOAR role, and check whether the same caller also triggered [DisableSecurityHub](/events/aws-disablesecurityhub/), `BatchUpdateFindingsV2`, [ArchiveFindings](/events/aws-archivefindings/), or [CreateFilter](/events/aws-createfilter/) in GuardDuty.
3. Re-open (`Workflow.Status: "NEW"`) any unauthorized suppressed findings and investigate the underlying alerts immediately.
4. Restrict `securityhub:BatchUpdateFindings` (and `BatchUpdateFindingsV2`) to dedicated security-operations roles via IAM/SCP guardrails, using the fine-grained condition key `securityhub:ASFFSyntaxPath/Workflow.Status` where needed to block unauthorized `SUPPRESSED`/`RESOLVED` transitions.

### Sample Event

**Synthetic scenario.** Draco bulk-suppresses an active GuardDuty finding routed into Security Hub (`Workflow.Status: "SUPPRESSED"`) via AWS CLI. Exact CloudTrail `responseElements` serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:32:18Z",
  "eventSource": "securityhub.amazonaws.com",
  "eventName": "BatchUpdateFindings",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/securityhub.batch-update-findings",
  "requestParameters": {
    "FindingIdentifiers": [
      {
        "Id": "arn:aws:guardduty:us-east-1:555123456789:detector/a1b2c3d4e5f60718293a4b5c6d7e8f90/finding/0123456789abcdef0123456789abcdef",
        "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty"
      }
    ],
    "Note": {
      "Text": "False positive - routine maintenance",
      "UpdatedBy": "draco"
    },
    "Workflow": {
      "Status": "SUPPRESSED"
    }
  },
  "responseElements": {
    "ProcessedFindings": [
      {
        "Id": "arn:aws:guardduty:us-east-1:555123456789:detector/a1b2c3d4e5f60718293a4b5c6d7e8f90/finding/0123456789abcdef0123456789abcdef",
        "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty"
      }
    ],
    "UnprocessedFindings": []
  },
  "requestID": "90000000-0000-4000-8000-000300000051",
  "eventID": "90000000-0000-4000-8000-000300000052",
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

- [AWS Security Hub API: BatchUpdateFindings](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindings.html)
- [AWS Security Hub API: BatchUpdateFindingsV2](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindingsV2.html)
- [Logging AWS Security Hub API calls with AWS CloudTrail](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cloudtrail-logs.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
