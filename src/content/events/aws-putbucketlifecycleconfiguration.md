---
title: PutBucketLifecycleConfiguration
description: Creates or replaces an S3 bucket lifecycle configuration.
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485
  - T1685.002
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; XML-like LifecycleConfiguration serialization requires lab capture."
---

### Event

Sets the complete S3 lifecycle configuration, replacing any existing configuration. Rules can expire objects, transition storage classes, or manage noncurrent versions; inspect every rule and filter, not just the operation name.

### Security Context

Unauthorized expiration can shorten log retention (T1485 and T1685.002 in a destructive log-bucket scenario). Approved retention and storage-tiering management are common. Expiration is based on object age and processed asynchronously, not exactly 24 hours after the API call. Current-version expiration in a versioning-enabled bucket creates delete markers; noncurrent-version expiration is separate.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketLifecycle`. Note that the modern REST API (`PutBucketLifecycleConfiguration`) logs under the CloudTrail event name `PutBucketLifecycle`, as reflected in AWS Security Hub and CloudWatch filter patterns. Check collection scope and retention before interpreting absent records.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket ARN and account ownership. |
| `requestParameters.LifecycleConfiguration` | Illustrated rule statuses, filters, expiration, and transitions; recover stored configuration for a complete comparison. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, bucket Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm approval and request outcome, then compare `GetBucketLifecycleConfiguration` with the entire prior configuration.
2. Evaluate matching existing and future objects, age thresholds, versioning, and Object Lock protections.
3. Inspect object/version inventory and lifecycle notifications to establish what actually expired.
4. Correlate with [DeleteObjects](/events/aws-deleteobjects/) and [PutBucketLifecycle](/events/aws-putbucketlifecycle/), restore the approved retention configuration, and assess surviving versions and external copies.

### Sample Event

**Synthetic scenario.** Draco applies a one-day current-version expiration rule across a fictional CloudTrail log bucket using a long-term IAM user access key. It does not specify noncurrent-version expiration and does not prove permanent loss after 24 hours. Exact CloudTrail XML-like `LifecycleConfiguration` nesting remains unverified against a captured event.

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
  "eventTime": "2026-04-15T23:25:09Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketLifecycle",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-bucket-lifecycle-configuration]",
  "requestParameters": {
    "bucketName": "fantasticlogs-cloudtrail",
    "Host": "fantasticlogs-cloudtrail.s3.amazonaws.com",
    "lifecycle": [
      ""
    ],
    "LifecycleConfiguration": {
      "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
      "Rule": [
        {
          "ID": "expire-cloudtrail-logs",
          "Status": "Enabled",
          "Filter": {
            "Prefix": ""
          },
          "Expiration": {
            "Days": 1
          }
        }
      ]
    }
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101100000",
  "eventID": "90000000-0000-4000-8000-000101100001",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-cloudtrail"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-cloudtrail.s3.amazonaws.com"
  }
}
```

### Sources

- [PutBucketLifecycleConfiguration API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html)
- [Expiration and versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html)
- [Troubleshooting lifecycle timing](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html)
- [CloudTrail lifecycle event name](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
