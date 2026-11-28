---
title: DeleteObject
description: "Deletes an S3 object or a specified version, depending on versioning state."
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

For general purpose buckets, a delete without `versionId` permanently removes an unversioned object, creates a delete marker with versioning enabled, or handles the null version when versioning is suspended. A specified `versionId` targets that version, including a delete marker. Object Lock and MFA Delete can impose additional constraints; removing a current view does not necessarily erase retained versions.

### Security Context

Unauthorized deletion can cause data destruction (T1485); ordinary retention and application updates also delete objects. A successful delete can occur for a nonexistent key. Verify prior existence, versions, and affected consumers before claiming data destruction.

### Log Source

CloudTrail data event with `eventSource: s3.amazonaws.com` and `eventName: DeleteObject`. Object data events require configured collection, such as an appropriately scoped trail or CloudTrail Lake event data store. They are not included in Event history or default management-event collection. Check `errorCode` and `errorMessage` and resulting resource state; a `null` response does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `requestParameters.key`, `requestParameters.versionId` | Target bucket, object key, and any specified version ID. |
| `resources` | Bucket and object ARNs plus bucket-owner account context. |
| `responseElements` | Inspect available delete-marker or version information; an illustrative `null` response lacks these details. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Attribute the caller and compare with approved workflows. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish failed requests from completed deletions. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target, and timing with the approved workflow.
2. Recover bucket versioning state, prior object existence, Object Lock retention or legal hold, and any MFA Delete requirements.
3. Determine whether the action permanently removed a version or inserted a delete marker, and whether recovery copies remain.
4. Correlate application failures and [DeleteObjects](/events/aws-deleteobjects/) or lifecycle changes. Do not infer parser failure from the key name.

### Sample Event

**Synthetic scenario.** Draco targets a manifest key without `versionId` using a long-term IAM user access key. The record does not show versioning state, prior content, or whether downstream processing failed. Exact CloudTrail field presence and response nesting remain unverified against a captured event.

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
  "eventTime": "2026-04-15T20:55:11Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "DeleteObject",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.delete-object]",
  "requestParameters": {
    "bucketName": "fantasticlogs-occamy-ingest",
    "Host": "fantasticlogs-occamy-ingest.s3.us-east-1.amazonaws.com",
    "key": "raw/cloudtrail/2026-04-15/manifest.json"
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 0
  },
  "requestID": "PXEXAMPLE123ABCD",
  "eventID": "90000000-0000-4000-8000-000011110011",
  "readOnly": false,
  "resources": [
    {
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::fantasticlogs-occamy-ingest/raw/cloudtrail/2026-04-15/manifest.json"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-occamy-ingest"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-occamy-ingest.s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteObject API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
