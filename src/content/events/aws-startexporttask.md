---
title: StartExportTask
description: "Starts an RDS data export to Amazon S3."
tactics:
  - collection
  - exfiltration
techniques:
  - T1213.006
  - T1537
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Starts an asynchronous Amazon RDS export of a DB snapshot or DB cluster to Amazon S3 in Apache Parquet format (suitable for analytics, not a directly restorable RDS snapshot). The destination S3 bucket must reside in the same Region as the source. Export requires IAM role trust for `export.rds.amazonaws.com`, S3 write permissions, and KMS authorization (`iam:PassRole` on `iamRoleArn`).

### Security Context

Unauthorized export can collect structured database contents into S3 (`T1213.006`) or transfer them to another account's bucket (`T1537`) where destination ownership supports that interpretation. Approved analytics pipelines use the same API. `status: STARTING` and `totalExtractedDataInGB: 0` do not establish completed export or caller read access to the exported files.

### Log Source

AWS CloudTrail management event with `eventSource: rds.amazonaws.com` and `eventName: StartExportTask`. Check `errorCode`, `errorMessage`, and subsequent export task completion via `DescribeExportTasks`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.sourceArn`, `requestParameters.exportOnly` | Source snapshot/cluster ARN and optional database/table subset. |
| `requestParameters.s3BucketName`, `requestParameters.s3Prefix`, `requestParameters.iamRoleArn`, `requestParameters.kmsKeyId` | Destination S3 bucket/prefix, export IAM role, and KMS encryption key. |
| `responseElements.status`, `responseElements.percentProgress` | Initial status (`STARTING`); follow task warnings, failures, and completion separately. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, RDS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected export requests from initiated tasks. |

### What to Investigate

1. Confirm the operation outcome and compare caller, source snapshot, destination bucket, and timing with approved analytics workflows. Review failed attempts separately.
2. Verify destination S3 bucket account ownership (same-account vs. external account), export IAM role trust/permissions, and KMS grants.
3. Inspect preceding [CreateDBSnapshot](/events/aws-createdbsnapshot/) calls and track export completion (`DescribeExportTasks`) to determine which tables were actually exported.
4. Correlate subsequent S3 [GetObject](/events/aws-getobject/) or [CopyObject](/events/aws-copyobject/) activity against `s3BucketName` / `s3Prefix`.

### Sample Event

**Synthetic scenario.** Draco initiates an RDS snapshot export to `fantasticlogs-niffler-archive` using a long-term IAM user access key. The response shows `STARTING` with zero extracted bytes; the role's trust policy, bucket ownership, and any later download are not established by this record. Exact CloudTrail field presence and RDS timestamp formatting remain unverified against a captured event.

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
  "eventTime": "2026-04-15T20:55:27Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "StartExportTask",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.start-export-task",
  "requestParameters": {
    "exportTaskIdentifier": "phoenix-quarterly-export-2026-q1",
    "sourceArn": "arn:aws:rds:us-east-1:555123456789:snapshot:phoenix-prod-db-snapshot-2026-04-12",
    "s3BucketName": "fantasticlogs-niffler-archive",
    "iamRoleArn": "arn:aws:iam::555123456789:role/OccamyPipelineRole",
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001",
    "s3Prefix": "customers/2026-q1/"
  },
  "responseElements": {
    "exportTaskIdentifier": "phoenix-quarterly-export-2026-q1",
    "sourceArn": "arn:aws:rds:us-east-1:555123456789:snapshot:phoenix-prod-db-snapshot-2026-04-12",
    "s3Bucket": "fantasticlogs-niffler-archive",
    "s3Prefix": "customers/2026-q1/",
    "iamRoleArn": "arn:aws:iam::555123456789:role/OccamyPipelineRole",
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001",
    "status": "STARTING",
    "percentProgress": 0,
    "totalExtractedDataInGB": 0,
    "snapshotTime": "Apr 12, 2026 6:00:00 AM",
    "taskStartTime": "Apr 15, 2026 8:55:27 PM"
  },
  "requestID": "90000000-0000-4000-8000-000110110100",
  "eventID": "90000000-0000-4000-8000-000110110101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "rds.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [StartExportTask API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_StartExportTask.html)
- [Exporting DB snapshot data to Amazon S3](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ExportSnapshot.html)
- [RDS CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
