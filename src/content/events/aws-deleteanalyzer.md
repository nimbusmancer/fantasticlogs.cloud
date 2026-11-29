---
title: DeleteAnalyzer
description: "Deletes an AWS IAM Access Analyzer analyzer, halting continuous detection of externally shared IAM roles, S3 buckets, KMS keys, and snapshots."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - IAM Access Analyzer
tags: ["AWS", "IAM Access Analyzer", "Defense Impairment"]
reviewNote: "Full audit reviewed: November 29, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Permanently deletes an IAM Access Analyzer external-access or unused-access analyzer (`analyzerName`) in an AWS Region (`access-analyzer:DeleteAnalyzer`). Deleting an analyzer immediately stops automated monitoring for cross-account/public resource-policy exposures (IAM trust policies, S3 bucket policies, KMS key policies, EBS/RDS snapshot shares, Secrets Manager policies) and wipes all existing findings stored under that analyzer.

### Security Context

Because IAM Access Analyzer immediately flags cross-account backdoors—such as adding an external AWS account to an IAM role trust policy (`UpdateAssumeRolePolicy`), sharing an S3 bucket (`PutBucketPolicy`), or exposing a KMS key (`PutKeyPolicy`)—adversaries may call `DeleteAnalyzer` (or `CreateArchiveRule` to silently auto-archive findings) right before planting cross-account persistence or staging data exfiltration (`T1685`). Because analyzers are deployed once per Region via landing-zone IaC and almost never deleted manually, any unexpected `DeleteAnalyzer` call is a high-signal defense-impairment event.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: access-analyzer.amazonaws.com` and `eventName: DeleteAnalyzer` (monitor alongside `CreateArchiveRule` and `UpdateFindings`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Deletes an IAM Access Analyzer monitoring instance (`DeleteAnalyzer`). |
| `requestParameters.analyzerName` | Name of the deleted external-access or unused-access analyzer (often organization-scoped). |
| `userIdentity.arn` | Principal deleting the analyzer; verify against security landing-zone IaC roles. |
| `awsRegion` | Affected AWS Region (watch for multi-Region deletion loops). |
| `sourceIPAddress` | Source IP issuing the deletion; correlate with `userAgent`. |
| `recipientAccountId` | Account (or delegated Access Analyzer admin account) whose monitoring was removed. |

### What to Investigate

1. Check immediately for follow-on external-sharing backdoors that Access Analyzer would have caught: [UpdateAssumeRolePolicy](/events/aws-updateassumerolepolicy/), [PutBucketPolicy](/events/aws-putbucketpolicy/), [PutKeyPolicy](/events/aws-putkeypolicy/), [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/), or [ModifyDBClusterSnapshotAttribute](/events/aws-modifydbclustersnapshotattribute/).
2. Correlate parallel security-service disablement by the same caller: [DisableMacie](/events/aws-disablemacie/), [DisableSecurityHub](/events/aws-disablesecurityhub/), [DeleteDetector](/events/aws-deletedetector/), or [StopConfigurationRecorder](/events/aws-stopconfigurationrecorder/).
3. Re-create the analyzer immediately (`CreateAnalyzer`, organization or account scope) so Access Analyzer re-scans all resource policies for newly planted external trusts.
4. Enforce an SCP denying `access-analyzer:DeleteAnalyzer` and `access-analyzer:CreateArchiveRule` outside dedicated security-admin roles.

### Sample Event

**Synthetic scenario.** Draco deletes the organization-wide IAM Access Analyzer (`org-external-access-analyzer`) in `us-east-1` via AWS CLI. Exact CloudTrail serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T21:05:11Z",
  "eventSource": "access-analyzer.amazonaws.com",
  "eventName": "DeleteAnalyzer",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/accessanalyzer.delete-analyzer",
  "requestParameters": {
    "analyzerName": "org-external-access-analyzer"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000161",
  "eventID": "90000000-0000-4000-8000-000300000162",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "access-analyzer.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [AWS IAM Access Analyzer API: DeleteAnalyzer](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_DeleteAnalyzer.html)
- [Logging IAM Access Analyzer API calls with AWS CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-cloudtrail-logging.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
