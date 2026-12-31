---
title: PutObjectLockRetention
description: "Modifies or overrides Amazon S3 Object Lock Governance-mode retention on an object version using BypassGovernanceRetention."
tactics:
  - impact
techniques:
  - T1490
csp: AWS
service: AWS - S3
tags: ["AWS", "S3", "Object Lock", "Ransomware"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; CloudTrail S3 Data Event BypassGovernanceRetention parameter serialization awaits lab capture."
---

### Event

Places, shortens, or clears an Amazon S3 Object Lock retention period (`Retention.Mode` and `Retention.RetainUntilDate`) on a specific versioned S3 object via the S3 `PutObjectRetention` API (recorded in CloudTrail S3 Data Events as `PutObjectLockRetention`). Objects protected under **Compliance mode** cannot be shortened or bypassed by any principal—including the AWS root user—whereas objects under **Governance mode** can be unlocked or deleted early when a caller holds `s3:BypassGovernanceRetention` and sends the `x-amz-bypass-governance-retention: true` header.

### Security Context

Overriding Governance-mode S3 Object Lock retention (paired with `DeleteObject` / `DeleteObjects` passing `BypassGovernanceRetention: true`) is a classic cloud ransomware anti-recovery maneuver (`T1490`) targeting backup, log-archive, and immutable data buckets. Because S3 has no standalone `DeleteObjectRetention` API—and `PutObjectRetention` rejects past `RetainUntilDate` timestamps with `InvalidArgument` even when `x-amz-bypass-governance-retention: true` is supplied—attackers holding `s3:BypassGovernanceRetention` either clear Governance retention by sending an empty `Retention` configuration (`{}` / `--retention '{}'`) with the bypass header, shorten `RetainUntilDate` to a near-future timestamp, or directly delete locked object versions with the governance-bypass header. Compliance-driven retention extensions (`RetainUntilDate` pushed forward without bypass) are routine, whereas **any** `x-amz-bypass-governance-retention: true` override on backup or CloudTrail buckets demands immediate triage.

### Log Source

AWS CloudTrail **Data Events** (`managementEvent: false`, `eventCategory: Data`) with `eventSource: s3.amazonaws.com` and `eventName: PutObjectLockRetention` (also monitor `DeleteObject` and `DeleteObjects` calls containing `x-amz-bypass-governance-retention` in `requestParameters`). **Not enabled by default:** requires S3 Data Events enabled on the protected bucket.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | CloudTrail S3 Data Event for `PutObjectRetention` (`PutObjectLockRetention`). |
| `requestParameters.bucketName` | Target S3 Object Lock bucket (high-priority on backup, audit-log, or financial archive buckets). |
| `requestParameters.key` | Targeted object key (paired with `requestParameters.versionId`). |
| `requestParameters.x-amz-bypass-governance-retention` | `true` confirms an active Governance-mode WORM override using `s3:BypassGovernanceRetention`. |
| `requestParameters.Retention` | Shows the new `Mode` (`GOVERNANCE`) and shortened `RetainUntilDate` timestamp. |
| `additionalEventData.objectRetentionInfo` | Summarizes effective S3 Object Lock retention mode and `retainUntilDate` recorded by CloudTrail where emitted. |
| `userIdentity.arn` | Principal bypassing WORM lock; very few break-glass roles should ever hold `s3:BypassGovernanceRetention`. |

### What to Investigate

1. Alert immediately on any `PutObjectLockRetention`, [DeleteObject](/events/aws-deleteobject/), or [DeleteObjects](/events/aws-deleteobjects/) call where `x-amz-bypass-governance-retention` is `true` or `RetainUntilDate` is shortened.
2. Check for companion [PutObjectLegalHold](/events/aws-putobjectlegalhold/) calls clearing `Status: OFF`, [PutBucketLifecycle](/events/aws-putbucketlifecycle/) accelerated expiration rules, and [DeleteRecoveryPoint](/events/aws-deleterecoverypoint/) calls in AWS Backup.
3. Audit IAM policies granting `s3:BypassGovernanceRetention` and verify whether critical backup/log buckets should be migrated from **Governance** mode to **Compliance** mode.
4. Review whether `DeleteObject` / `DeleteObjects` already succeeded against the unlocked object versions and check cross-Region replication buckets for intact copies.

### Sample Event

**Synthetic scenario.** Draco invokes `PutObjectRetention` with `x-amz-bypass-governance-retention: true` against a locked backup archive version in `prod-immutable-backups-555123456789` to shorten its retention period before deletion. Exact CloudTrail S3 Data Event XML/JSON parameter formatting remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:40:12Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutObjectLockRetention",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-object-retention",
  "requestParameters": {
    "bucketName": "prod-immutable-backups-555123456789",
    "key": "backups/2026-04/ledger-full.tar.zst",
    "versionId": "3HL4kqtJlcpXroDTDmjxbZRoEXAMPLE1",
    "retention": "",
    "Host": "prod-immutable-backups-555123456789.s3.us-east-1.amazonaws.com",
    "x-amz-bypass-governance-retention": "true",
    "Retention": {
      "Mode": "GOVERNANCE",
      "RetainUntilDate": "2026-04-15T20:41:00Z"
    }
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ExampleS3Id2TokenForPutObjectLockRetention01=",
    "objectRetentionInfo": {
      "retentionMode": "GOVERNANCE",
      "retainUntilDate": "2026-04-15T20:41:00Z"
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000071",
  "eventID": "90000000-0000-4000-8000-000300000072",
  "readOnly": false,
  "resources": [
    {
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::prod-immutable-backups-555123456789/backups/2026-04/ledger-full.tar.zst"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::prod-immutable-backups-555123456789"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "prod-immutable-backups-555123456789.s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon S3 API: PutObjectRetention](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectRetention.html)
- [Locking objects with S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-overview.html)
- [Logging Amazon S3 API calls using AWS CloudTrail](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
