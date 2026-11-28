---
title: PutBucketReplication
description: "Creates or replaces an S3 bucket replication configuration."
tactics:
  - exfiltration
techniques:
  - T1537
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Replaces replication rules and the IAM replication role on a bucket. Source and destination buckets require versioning and appropriate role/bucket permissions. Live replication generally covers eligible new object writes after configuration; existing objects require a separate S3 Batch Replication job. Filters, supported object states, ownership, and KMS configuration constrain replication, and enabling a rule does not guarantee completion.

### Security Context

Unauthorized cross-account replication can support Transfer Data to Cloud Account (T1537). Backup and regional resilience are legitimate uses. Do not claim every object is mirrored or that the source has no observable replication activity.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketReplication`. Check `errorCode`, `errorMessage`, and resulting replication configuration; `responseElements: null` does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Source bucket ARN and account context. |
| `requestParameters.ReplicationConfiguration.Role` | IAM replication role and its trust/permission dependencies (`iam:PassRole` required). |
| `requestParameters.ReplicationConfiguration.Rule` | Filters, destination account/bucket, KMS encryption selection, ownership, and delete-marker behavior. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected configurations from accepted replication rules. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, source bucket, and timing with the approved workflow.
2. Compare full previous/new configuration and confirm destination account ownership, versioning, and replication-role permissions (correlate [CreateRole](/events/aws-createrole/) / [PutRolePolicy](/events/aws-putrolepolicy/)).
3. Assess matching object scope, KMS opt-in/permissions, and existing-object handling. The sample's disabled `DeleteMarkerReplication` does not copy delete markers.
4. Check S3 replication status/metrics and destination objects; correlate [CopyObject](/events/aws-copyobject/) only where evidence links the workflows.

### Sample Event

**Synthetic scenario.** Draco enables an all-prefix replication rule from `fantasticlogs-occamy-ingest` to an external-account bucket (`555666661337`) using a long-term IAM user access key. Prerequisites and actual replicated objects are absent, so continuous successful copying is not established. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T23:48:07Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketReplication",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-bucket-replication]",
  "requestParameters": {
    "bucketName": "fantasticlogs-occamy-ingest",
    "Host": "fantasticlogs-occamy-ingest.s3.amazonaws.com",
    "replication": [
      ""
    ],
    "ReplicationConfiguration": {
      "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
      "Role": "arn:aws:iam::555123456789:role/draco-replication-role",
      "Rule": [
        {
          "ID": "exfil-to-666",
          "Status": "Enabled",
          "Priority": 1,
          "Filter": {
            "Prefix": ""
          },
          "DeleteMarkerReplication": {
            "Status": "Disabled"
          },
          "Destination": {
            "Bucket": "arn:aws:s3:::draco-exfil-bucket-666",
            "Account": "555666661337",
            "AccessControlTranslation": {
              "Owner": "Destination"
            }
          }
        }
      ]
    }
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101101000",
  "eventID": "90000000-0000-4000-8000-000101101001",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-occamy-ingest"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-occamy-ingest.s3.amazonaws.com"
  }
}
```

### Sources

- [PutBucketReplication API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html)
- [Replication requirements](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html)
- [What does and does not replicate](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
