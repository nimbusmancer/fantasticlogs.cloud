---
title: CopyObject
description: "Copies an S3 object to another key or bucket."
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; cross-account CopyObject account/byte serialization awaits lab capture."
---

### Event

Copies an existing S3 object to another key or bucket, requiring source `s3:GetObject` and destination `s3:PutObject` authorization plus applicable KMS permissions. A single `CopyObject` supports up to 5 GB; larger objects use multipart copy (`UploadPartCopy`). Because S3 executes the copy server-side, even an HTTP 200 response can contain an inline copy error.

### Security Context

Unauthorized cross-account or cross-bucket copying can collect data (`T1530`) or transfer objects directly to an attacker-controlled AWS account (`T1537`) without pulling the payload through an attacker's host. Routine ETL, backup, and migration jobs use the same API. Bucket names or Region changes alone do not prove ownership or malicious intent.

### Log Source

AWS CloudTrail **S3 data event** (`eventCategory: Data`, `managementEvent: false`, `readOnly: false`) with `eventSource: s3.amazonaws.com` and `eventName: CopyObject`. Object data events require explicit CloudTrail data-event selectors (or an Event Data Store) and are **not** included in CloudTrail Event history or default management-event trails. The request executes against the destination bucket's regional endpoint (`awsRegion` matches the destination endpoint); cross-account visibility depends on which account has S3 data events enabled for the source or destination bucket.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Calling principal and credential context. |
| `requestParameters.bucketName`, `requestParameters.key` | Destination bucket and object key. |
| `requestParameters.x-amz-copy-source` | Source bucket, key, and optional version ID; preserve raw URL encoding before decoding. |
| `resources` | Source and destination bucket/object ARNs and owning `accountId` values where recorded. |
| `additionalEventData` | Transport metadata (`bytesTransferredOut` reflects HTTP response metadata, not necessarily the full server-side copied object size). |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, destination endpoint Region, receiving account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish failed or denied copies from accepted requests. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, source/destination buckets, and timing against approved replication or ETL workflows.
2. Verify owning `accountId` for both source and destination buckets in `resources` and inspect object sensitivity and bucket policies.
3. Check CloudTrail data-event logs in both source and destination accounts (or S3 Server Access Logs) to verify whether the copy completed and what other objects were copied.
4. Correlate [GetObject](/events/aws-getobject/) and [PutBucketPolicy](/events/aws-putbucketpolicy/) activity to determine how access was enabled and scoped.

### Sample Event

**Synthetic cross-account scenario.** An IAM user (`draco` in account `555123456789`) copies an object from an account-owned bucket to external bucket `draco-exfil-bucket-666` (`555666661337`) in `us-west-2`. Exact cross-account `CopyObject` field presence (`recipientAccountId`, `resources[]`, `bytesTransferredOut`) remains unverified against a lab capture.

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
  "eventTime": "2026-04-15T19:38:54Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "CopyObject",
  "awsRegion": "us-west-2",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.copy-object]",
  "requestParameters": {
    "bucketName": "draco-exfil-bucket-666",
    "Host": "draco-exfil-bucket-666.s3.us-west-2.amazonaws.com",
    "x-amz-copy-source": "fantasticlogs-niffler-archive/customers/2026-q1/customer-pii-export.parquet",
    "key": "stolen/customer-pii-export.parquet"
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0.0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "fqzX1iZV6ImDtkFxbGvziOE6fUwryRa+PhnLckfVAkLNHdbCAHNq4l/yckUd1a2HNJPL6NAS01U=",
    "bytesTransferredOut": 234.0
  },
  "requestID": "90000000-0000-4000-8000-000000001001",
  "eventID": "90000000-0000-4000-8000-000000001010",
  "readOnly": false,
  "resources": [
    {
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::draco-exfil-bucket-666/stolen/customer-pii-export.parquet"
    },
    {
      "accountId": "555666661337",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::draco-exfil-bucket-666"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-niffler-archive"
    },
    {
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::fantasticlogs-niffler-archive/customers/2026-q1/customer-pii-export.parquet"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "draco-exfil-bucket-666.s3.us-west-2.amazonaws.com"
  }
}
```

### Sources

- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
