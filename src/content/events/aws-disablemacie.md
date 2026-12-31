---
title: DisableMacie
description: "Disables Amazon Macie in an AWS account and Region, halting S3 sensitive-data discovery, bucket-exposure monitoring, and DLP policy alerts."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - Macie
tags: ["AWS", "Macie", "DLP"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Disables Amazon Macie (`macie2:DisableMacie`) for the calling AWS account in a specific Region, terminating automated S3 bucket security-posture monitoring, sensitive-data (PII/credentials/financial data) discovery jobs, and Macie finding publication to EventBridge and Security Hub. Unlike `UpdateMacieSession` (`status: PAUSED`), `DisableMacie` **permanently and irreversibly deletes** all existing Macie findings, sensitive data discovery jobs, custom data identifiers, allow lists, findings filters, and the account's Macie session in that Region. In multi-account deployments, `DisableMacie` fails with `ValidationException`/`ConflictException` while a member account remains associated with a Macie administrator or while an administrator still has associated members (Organizations-managed members must first be removed by the administrator via `DisassociateMember`/`DeleteMember`; invited members call `DisassociateFromAdministratorAccount`).

### Security Context

Disabling Macie both blinds data-security/DLP teams right before exposing S3 buckets publicly or staging bulk S3 collection and permanently wipes prior Macie findings and discovery configuration in that Region (`T1685`). Alongside `DisableMacie`, monitor `DisassociateFromAdministratorAccount`, `DisassociateMember`/`DeleteMember`, `CreateFindingsFilter` (auto-archiving Macie alerts), and `UpdateMacieSession` (`status: PAUSED`). Because Macie is rarely disabled outside formal FinOps/security decommissioning, any unplanned call is a high-priority defense-impairment alert.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: macie2.amazonaws.com` and `eventName: DisableMacie` (also watch `UpdateMacieSession`, `DisassociateFromAdministratorAccount`, and `CreateFindingsFilter`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Terminates Amazon Macie DLP and S3 posture monitoring (`DisableMacie`). |
| `awsRegion` | Affected AWS Region (Macie is regional; watch for multi-Region teardown loops). |
| `userIdentity.arn` | Principal disabling Macie; confirm against authorized security-engineering roles. |
| `sourceIPAddress` | Source IP issuing the disablement; correlate with `userAgent`. |
| `recipientAccountId` | AWS account whose S3 data-security monitoring was turned off. |
| `eventTime` | Timestamp marking the start of the Macie monitoring gap. |
| `errorCode`, `errorMessage` | Distinguish blocked multi-account attempts (`ValidationException`/`ConflictException` while member/admin associations exist) or `AccessDeniedException` from destructive disablement. |

### What to Investigate

1. Confirm authorization immediately and check all active AWS Regions for additional `DisableMacie` or `UpdateMacieSession` (`PAUSED`) calls.
2. Pivot into S3 control-plane and data-plane events by the same caller: [PutAccountPublicAccessBlock](/events/aws-putaccountpublicaccessblock/), [PutBucketPublicAccessBlock](/events/aws-putbucketpublicaccessblock/), [PutBucketPolicy](/events/aws-putbucketpolicy/), [GetObject](/events/aws-getobject/), and [CopyObject](/events/aws-copyobject/).
3. Check for parallel security-tool disablement: [DeleteAnalyzer](/events/aws-deleteanalyzer/), [DisableSecurityHub](/events/aws-disablesecurityhub/), [DeleteDetector](/events/aws-deletedetector/), `macie2:DisassociateFromAdministratorAccount`, or GuardDuty [DisassociateFromAdministratorAccount](/events/aws-disassociatefromadministratoraccount/).
4. Re-enable Macie via the delegated Macie administrator account (remembering that `DisableMacie` permanently wipes prior findings, discovery jobs, custom data identifiers, allow lists, and filters—re-deploy those configurations from IaC) and restrict `macie2:Disable*` / `UpdateMacieSession` via AWS Organizations SCPs.

### Sample Event

**Synthetic scenario.** Draco disables Amazon Macie in `us-east-1` for account `555123456789` via AWS CLI; `errorCode` and `errorMessage` are absent because the call succeeds. Exact CloudTrail serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T21:06:33Z",
  "eventSource": "macie2.amazonaws.com",
  "eventName": "DisableMacie",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/macie2.disable-macie",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000171",
  "eventID": "90000000-0000-4000-8000-000300000172",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "macie2.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon Macie API: DisableMacie](https://docs.aws.amazon.com/macie/latest/APIReference/macie.html#macie-DisableMacie)
- [Logging Amazon Macie API calls with AWS CloudTrail](https://docs.aws.amazon.com/macie/latest/user/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
