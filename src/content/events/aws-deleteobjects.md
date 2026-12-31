---
title: DeleteObjects
description: Requests deletion of multiple S3 object keys or specific versions in one batch.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Requests multiple object deletions in a single request. The API can return both successful items and per-object errors in an HTTP 200 response. In a versioning-enabled bucket, deleting a key without a version ID normally creates a delete marker; deleting a specified version can permanently remove that version.

### Security Context

Unauthorized batch object deletion destroys cloud storage data (`T1485`) and can erase archived logs when targeting a CloudTrail or Flow Log bucket. Approved retention cleanup is also common. Assess versioning, Object Lock, permissions, and retained copies before concluding the bucket was emptied or evidence became unrecoverable.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail data event with `eventSource: s3.amazonaws.com` and `eventName: DeleteObjects`. S3 object data-event logging must be configured for the relevant resources and operations on a trail or CloudTrail Lake event data store. These events are not recorded in Event history; default management-event collection is insufficient. Crucially, the parent `DeleteObjects` CloudTrail record does **not** deserialize the XML `POST /?delete` request body into individual keys—it logs `"delete": ""` and a bucket-wide `ARNPrefix` in `resources`. To expose per-key visibility, CloudTrail also emits separate individual `DeleteObject` data events for each object processed in the batch (unless excluded via advanced event selectors).

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket ARN (`AWS::S3::Bucket`) and bucket-wide object prefix (`AWS::S3::Object` with `ARNPrefix: "arn:aws:s3:::<bucket>/"`); individual deleted object ARNs are not listed in `DeleteObjects.resources`. |
| `requestParameters.delete` | Recorded as an empty string (`""`) representing the `?delete` query subresource—CloudTrail does not parse the XML `<Delete>` body into `requestParameters`. Pivot to companion per-object `DeleteObject` data events for individual keys and version IDs. |
| `responseElements` | May not expose per-object API results; `null` does not prove every deletion succeeded. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, recording Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm approval and pivot immediately to the companion individual [DeleteObject](/events/aws-deleteobject/) data events emitted for each processed object in the batch (or S3 Server Access Logs / client output if individual `DeleteObject` events were filtered out) to identify exact keys, version IDs, and per-object outcomes.
2. Inspect version IDs, delete markers, Object Lock protections, and remaining versions.
3. Compare the enumerated deleted keys against bucket inventory and independent copies rather than assuming a batch request succeeded for every object.
4. Correlate with [DeleteBucket](/events/aws-deletebucket/) and [DeleteObject](/events/aws-deleteobject/), and protect surviving evidence through the incident process.

### Sample Event

**Synthetic scenario.** Draco issues a batch `DeleteObjects` (`POST /?delete`) call against `fantasticlogs-cloudtrail` using a long-term IAM user access key. As in real S3 CloudTrail records, `requestParameters.delete` is recorded as `""` and `resources` lists only the bucket ARN and bucket-wide `ARNPrefix`—individual deleted keys and version IDs appear in companion `DeleteObject` data events rather than inside this batch record. Versioning state and per-object outcomes are not shown. Sample is synthetic and not lab-captured.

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
    "delete": ""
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
      "type": "AWS::S3::Object",
      "ARNPrefix": "arn:aws:s3:::fantasticlogs-cloudtrail/"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-cloudtrail"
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
