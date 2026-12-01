---
title: PutBucketLifecycle
description: "Creates or replaces S3 lifecycle rules for expiration and storage management."
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485.001
  - T1490
  - T1685.002
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; XML-like LifecycleConfiguration serialization requires lab capture."
---

### Event

Replaces the bucket lifecycle configuration. The legacy `PutBucketLifecycle` API is deprecated in favor of `PutBucketLifecycleConfiguration`, but CloudTrail continues to log both under `eventName: PutBucketLifecycle`, so the event name alone does not prove deprecated tooling was used. Rules apply to matching existing and new objects. Expiration is age-based and asynchronous; current-version expiration creates delete markers in versioned buckets, while noncurrent-version expiration is separate.

### Security Context

Unauthorized short-window expiration rules trigger lifecycle-based data destruction (`T1485.001`), inhibit recovery when targeting backup buckets (`T1490`), and impair cloud log retention when targeting CloudTrail, VPC Flow Log, or SIEM archive buckets (`T1685.002`). Approved retention and storage-tiering management are common. A one-day rule on a prefix is evaluated asynchronously based on object age and does not erase the entire bucket exactly 24 hours after this request.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketLifecycle`. Check `errorCode`, `errorMessage`, and resulting bucket lifecycle state; `responseElements: null` does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket ARN and versioning/retention context. |
| `requestParameters.LifecycleConfiguration` | Full replacement rules, filters, status, and version-expiration actions. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected lifecycle updates from applied rules. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target bucket, and timing with the approved workflow.
2. Compare the entire previous and submitted configuration; check both added rules and omitted existing rules.
3. Resolve matching prefixes, object ages, versions, and Object Lock protections. Establish which objects become eligible rather than assuming all data is deleted.
4. Correlate resulting lifecycle actions, [DeleteObjects](/events/aws-deleteobjects/), [PutObjectLockRetention](/events/aws-putobjectlockretention/), and surviving versions; restore approved retention rules promptly on backup or CloudTrail log buckets.

### Sample Event

**Synthetic scenario.** Draco submits an enabled one-day expiration rule for `snapshots/` on a fictional backup bucket using a long-term IAM user access key. The sample proves neither deprecated-tool use nor expiration of every backup. Exact CloudTrail XML-like `LifecycleConfiguration` nesting remains unverified against a captured event.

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
  "eventTime": "2026-04-15T23:31:54Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketLifecycle",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-bucket-lifecycle-configuration]",
  "requestParameters": {
    "bucketName": "fantasticlogs-phoenix-backups",
    "Host": "fantasticlogs-phoenix-backups.s3.amazonaws.com",
    "lifecycle": [
      ""
    ],
    "LifecycleConfiguration": {
      "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
      "Rule": [
        {
          "ID": "wipe-backups",
          "Filter": {
            "Prefix": "snapshots/"
          },
          "Status": "Enabled",
          "Expiration": {
            "Days": 1
          }
        }
      ]
    }
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101100010",
  "eventID": "90000000-0000-4000-8000-000101100011",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-phoenix-backups"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-phoenix-backups.s3.amazonaws.com"
  }
}
```

### Sources

- [PutBucketLifecycleConfiguration API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html)
- [PutBucketLifecycle API (Deprecated)](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycle.html)
- [Expiration and versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html)
- [CloudTrail lifecycle event name](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485.001](https://attack.mitre.org/techniques/T1485/001/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
