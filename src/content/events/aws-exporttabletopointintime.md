---
title: ExportTableToPointInTime
description: "Exports an entire Amazon DynamoDB table snapshot directly to an Amazon S3 bucket—potentially in another AWS account."
tactics:
  - collection
  - exfiltration
techniques:
  - T1213.006
  - T1537
csp: AWS
service: AWS - DynamoDB
tags: ["AWS", "DynamoDB"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; ExportTableToPointInTime requestParameters/responseElements serialization awaits lab capture."
---

### Event

Triggers an asynchronous bulk export (`dynamodb:ExportTableToPointInTime`) of an entire Amazon DynamoDB table (at any point-in-time recovery timestamp) into an Amazon S3 bucket (`s3Bucket`, `s3BucketOwner`, `s3Prefix`) in DynamoDB JSON or Amazon Ion format. Point-in-Time Recovery (PITR) must be enabled on the table as a prerequisite, and cross-account exports require both `s3BucketOwner` and a destination bucket policy authorizing the caller's write actions. Unlike reading items via `Scan`/`Query` (which consumes table read capacity units and requires DynamoDB data-event logging to see), `ExportTableToPointInTime` dumps the entire table server-side with zero RCU impact.

### Security Context

Exporting a DynamoDB table directly to an external or attacker-owned S3 bucket is a fast, quiet, single-API cloud database collection and exfiltration vector (`T1213.006`, `T1537`) that bypasses DynamoDB query monitoring and leaves no VPC egress traffic. Even when exporting to a same-account S3 bucket, attackers often stage the export in an unmonitored bucket before downloading via `s3:GetObject`. Analytics pipelines and scheduled ETL jobs also call `ExportTableToPointInTime`, so alert immediately when `s3BucketOwner` differs from `recipientAccountId`, when `s3Bucket` is not a known data-lake bucket, or when an interactive IAM user initiates an export.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: dynamodb.amazonaws.com` and `eventName: ExportTableToPointInTime`. Inspect `requestParameters.tableArn`, `requestParameters.s3Bucket`, `requestParameters.s3BucketOwner`, and `requestParameters.s3Prefix`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.tableArn` | Source production DynamoDB table being exported in full. |
| `requestParameters.s3Bucket` | Destination S3 bucket receiving the dumped table data (pair with `requestParameters.s3Prefix`). |
| `requestParameters.s3BucketOwner` | Destination AWS account ID owning the S3 bucket; mismatch against `recipientAccountId` signals cross-account exfiltration. |
| `userIdentity.arn` | Principal triggering the bulk export; distinguish analytics ETL roles from interactive users. |
| `sourceIPAddress` | Client IP issuing the export request; correlate with `userAgent`. |
| `responseElements.exportDescription.exportArn` | Asynchronous export job ARN for checking completion status (`DescribeExport`) and total `billedSizeBytes`. |

### What to Investigate

1. Compare `requestParameters.s3BucketOwner` against `recipientAccountId` and verify whether `requestParameters.s3Bucket` is an authorized internal analytics/backup bucket.
2. Call `dynamodb:DescribeExport` on `exportArn` to determine `exportStatus` (`COMPLETED` vs. `FAILED`), `itemCount`, and `billedSizeBytes` exported.
3. Check for preceding `UpdateContinuousBackups` calls (enabling Point-in-Time Recovery right before export!) and follow-on [GetObject](/events/aws-getobject/) / [CopyObject](/events/aws-copyobject/) or [DeleteTable](/events/aws-deletetable/) calls.
4. Restrict `dynamodb:ExportTableToPointInTime` on sensitive tables via IAM/SCPs, and constrain export destinations by restricting the caller's `s3:PutObject`, `s3:PutObjectAcl`, and `s3:AbortMultipartUpload` permissions (for example, via SCPs requiring `aws:ResourceOrgID` or approved bucket ARNs—`dynamodb:ExportTableToPointInTime` accepts only the DynamoDB `table` resource type and has no S3 destination bucket condition key).

### Sample Event

**Synthetic scenario.** Draco exports the entire `prod-customer-sessions` DynamoDB table directly into an external S3 bucket (`draco-exfil-drop-999888777666`) owned by external AWS account `999888777666`. Exact CloudTrail `responseElements` serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:52:14Z",
  "eventSource": "dynamodb.amazonaws.com",
  "eventName": "ExportTableToPointInTime",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/dynamodb.export-table-to-point-in-time",
  "requestParameters": {
    "tableArn": "arn:aws:dynamodb:us-east-1:555123456789:table/prod-customer-sessions",
    "s3Bucket": "draco-exfil-drop-999888777666",
    "s3BucketOwner": "999888777666",
    "s3Prefix": "ddb-dump/2026-04-15",
    "exportFormat": "DYNAMODB_JSON"
  },
  "responseElements": {
    "exportDescription": {
      "exportArn": "arn:aws:dynamodb:us-east-1:555123456789:table/prod-customer-sessions/export/01713214334000-a1b2c3d4",
      "exportStatus": "IN_PROGRESS",
      "tableArn": "arn:aws:dynamodb:us-east-1:555123456789:table/prod-customer-sessions",
      "s3Bucket": "draco-exfil-drop-999888777666",
      "s3BucketOwner": "999888777666"
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000121",
  "eventID": "90000000-0000-4000-8000-000300000122",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "dynamodb.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon DynamoDB API: ExportTableToPointInTime](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExportTableToPointInTime.html)
- [DynamoDB data export to Amazon S3](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataExport.HowItWorks.html)
- [Actions, resources, and condition keys for Amazon DynamoDB](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
