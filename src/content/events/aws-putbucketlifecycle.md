---
title: PutBucketLifecycle
description: "Creates or replaces S3 lifecycle rules for expiration and storage management."
tactics:
  - impact
techniques:
  - T1485
  - T1490
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Documentation reviewed: September 30, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Replaces the bucket lifecycle configuration. The legacy PutBucketLifecycle API is deprecated in favor of PutBucketLifecycleConfiguration, but the CloudTrail event name PutBucketLifecycle does not prove use of legacy client tooling. Rules apply to matching existing and new objects. Expiration is age-based and asynchronous; current-version expiration may create delete markers, while noncurrent-version expiration is separate.

### Security Context

Unauthorized expiration can destroy data or inhibit recovery (T1485/T1490). Approved retention and cost management are common. A one-day rule on a prefix does not erase the entire bucket exactly 24 hours after this request.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketLifecycle`. Check errors and resulting resource state; a null response does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName` | Target bucket and versioning/retention context. |
| `requestParameters.LifecycleConfiguration` | Full replacement rules, filters, status, and version-expiration actions. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID` | Timeline, service Region, account, and correlation identifiers. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target, and timing with the approved workflow.
2. Compare the entire previous and submitted configuration; check both added rules and omitted existing rules.
3. Resolve matching prefixes, object ages, versions, and retention protections. Establish which objects become eligible rather than assuming all data is deleted.
4. Correlate resulting lifecycle actions and surviving versions; see [PutBucketLifecycleConfiguration](/events/aws-putbucketlifecycleconfiguration/) for the related API-oriented entry.

### Sample Event

**Synthetic scenario.** Draco submits an enabled one-day rule for snapshots/. The sample proves neither deprecated-tool use nor expiration of every backup.

Exact CloudTrail field presence, service-event details, response nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not establish content sensitivity, ownership intent, or downstream actions.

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
  "eventTime": "2026-04-15T23:31:54Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketLifecycle",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6]",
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
          "Prefix": "snapshots/",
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

- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycle.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html)
- [Related AWS guidance](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
