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
reviewNote: "Documentation reviewed: September 29, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Sets the complete lifecycle configuration, replacing any existing one. Rules can expire objects, transition storage, or manage versions; inspect every rule and filter, not just the operation name.

### Security Context

Unauthorized expiration can shorten evidence retention (T1485 and T1685.002 in a destructive log scenario). Approved retention and storage management are common. Expiration is based on object age and processed asynchronously, not exactly 24 hours after the API call. Current-version expiration in a versioning-enabled bucket creates delete markers; noncurrent-version expiration is separate.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketLifecycle`. Check collection scope and retention before interpreting absent records. The API title differs from the PutBucketLifecycle event name used in AWS’s documented CloudTrail filter pattern.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.bucketName` | Target bucket. |
| `requestParameters.LifecycleConfiguration` | Illustrated rule statuses, filters, expiration, and transitions; recover stored configuration for a complete comparison. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion` | Account and recording Region; distinguish caller, target, and resource scope. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting state; null response alone is not proof of success. |

### What to Investigate

1. Confirm approval and request outcome, then compare GetBucketLifecycleConfiguration with the entire prior configuration.
2. Evaluate matching existing and future objects, age thresholds, versioning, and Object Lock protections.
3. Inspect object/version inventory and lifecycle notifications to establish what actually expired.
4. Correlate with [DeleteObjects](/events/aws-deleteobjects/), restore the approved retention configuration, and assess surviving versions and external copies.

### Sample Event

**Synthetic scenario.** Draco requests a one-day current-version expiration rule across a fictional log bucket. It does not specify noncurrent-version expiration and does not prove permanent loss after 24 hours. The inherited XML-like CloudTrail field representation remains unverified. No top-level error is shown. Exact CloudTrail serialization and optional identity/session fields remain unverified by capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T21:42:08Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T23:25:09Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketLifecycle",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.6 Linux/5.15.0-1052-aws exe/x86_64.ubuntu.22 prompt/off command/s3api.put-bucket-lifecycle-configuration]",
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

- [Lifecycle configuration API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html)
- [Expiration and versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html)
- [Lifecycle timing](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html)
- [CloudTrail lifecycle event name](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
