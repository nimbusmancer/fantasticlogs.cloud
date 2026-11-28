---
title: DeleteObjects
description: Requests deletion of multiple S3 object keys or specific versions in one batch.
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485
  - T1685.002
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact requestParameters.delete and batch resources serialization require lab capture."
---

### Event

Requests multiple object deletions in a single request. The API can return both successful items and per-object errors in an HTTP 200 response. In a versioning-enabled bucket, deleting a key without a version ID normally creates a delete marker; deleting a specified version can permanently remove that version.

### Security Context

Unauthorized deletion may destroy data (T1485) or impair cloud log evidence (T1685.002). Approved retention cleanup is also common. Assess versioning, Object Lock, permissions, and retained copies before concluding the bucket was emptied or evidence became unrecoverable.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail data event with `eventSource: s3.amazonaws.com` and `eventName: DeleteObjects`. S3 object data-event logging must be configured for the relevant resources and operations on a trail or CloudTrail Lake event data store. These events are not recorded in Event history; default management-event collection is insufficient.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Bucket and any recorded object references. |
| `requestParameters.delete` | Illustrated batch payload (keys, version IDs, and quiet setting); exact CloudTrail encoding requires lab-capture verification. |
| `responseElements` | May not expose per-object API results; `null` does not prove every deletion succeeded. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, recording Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm approval and distinguish the batch request from actual item outcomes; retrieve client results or other evidence where available.
2. Inspect version IDs, delete markers, Object Lock protections, and remaining versions.
3. Compare requested keys with inventory and independent copies rather than treating a batch as all-or-nothing.
4. Correlate with [DeleteBucket](/events/aws-deletebucket/) and [DeleteObject](/events/aws-deleteobject/), and protect surviving evidence through the incident process.

### Sample Event

**Synthetic scenario.** Draco requests deletion of three fictional log keys without version IDs using a long-term IAM user access key. Versioning state and per-object outcomes are not shown, so permanent deletion or an empty bucket cannot be inferred. Exact CloudTrail serialization of `requestParameters.delete` (which is sent as an XML body on `POST /?delete`) and per-object `resources` arrays remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:46:33Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "DeleteObjects",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.delete-objects]",
  "requestParameters": {
    "bucketName": "fantasticlogs-cloudtrail",
    "Host": "fantasticlogs-cloudtrail.s3.us-east-1.amazonaws.com",
    "delete": {
      "objects": [
        {
          "key": "AWSLogs/555123456789/CloudTrail/us-east-1/2026/04/14/555123456789_CloudTrail_us-east-1_20260414T1810Z_aBcDeFgHiJ.json.gz"
        },
        {
          "key": "AWSLogs/555123456789/CloudTrail/us-east-1/2026/04/14/555123456789_CloudTrail_us-east-1_20260414T1815Z_kLmNoPqRsT.json.gz"
        },
        {
          "key": "AWSLogs/555123456789/CloudTrail/us-east-1/2026/04/14/555123456789_CloudTrail_us-east-1_20260414T1820Z_uVwXyZ012345.json.gz"
        }
      ],
      "quiet": false
    }
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 612,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 422
  },
  "requestID": "PXEXAMPLE456EFGH",
  "eventID": "90000000-0000-4000-8000-000011110101",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-cloudtrail"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::fantasticlogs-cloudtrail/AWSLogs/555123456789/CloudTrail/us-east-1/2026/04/14/555123456789_CloudTrail_us-east-1_20260414T1810Z_aBcDeFgHiJ.json.gz"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::fantasticlogs-cloudtrail/AWSLogs/555123456789/CloudTrail/us-east-1/2026/04/14/555123456789_CloudTrail_us-east-1_20260414T1815Z_kLmNoPqRsT.json.gz"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::fantasticlogs-cloudtrail/AWSLogs/555123456789/CloudTrail/us-east-1/2026/04/14/555123456789_CloudTrail_us-east-1_20260414T1820Z_uVwXyZ012345.json.gz"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-cloudtrail.s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteObjects API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
