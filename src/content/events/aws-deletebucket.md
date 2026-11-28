---
title: DeleteBucket
description: Deletes an empty S3 bucket, after all object versions and delete markers are removed.
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485
  - T1685.002
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes an S3 bucket only after it is completely empty, including all object versions and delete markers. This operation does not empty the bucket; prior object deletion or lifecycle expiration occurs separately.

### Security Context

Unauthorized bucket deletion can break a CloudTrail/Flow Log delivery sink (`T1685.002`) or cap a data-destruction sequence (`T1485`). Approved bucket retirement uses the same API. Deleting a bucket does not erase independent copies or stop CloudTrail Event history.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: s3.amazonaws.com` and `eventName: DeleteBucket`. Search the bucket's Region in Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target S3 bucket and ARN; recover its prior purpose and tags. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `eventID`, `requestID` | Account, bucket Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check `BucketNotEmpty` or `AccessDenied` failures (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm approval and inspect failures such as `BucketNotEmpty`. Verify whether the bucket was actually deleted.
2. Reconstruct preceding [DeleteObjects](/events/aws-deleteobjects/), [DeleteObject](/events/aws-deleteobject/), or [PutBucketLifecycleConfiguration](/events/aws-putbucketlifecycleconfiguration/) activity.
3. Identify dependent log producers (CloudTrail, VPC Flow Logs, ALB, GuardDuty) and verify whether independent copies exist.
4. Correlate with [StopLogging](/events/aws-stoplogging/) and [DeleteTrail](/events/aws-deletetrail/).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) deletes an already-empty bucket named `fantasticlogs-cloudtrail`. Preceding object deletions and trail changes are not shown. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:48:55Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "DeleteBucket",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.delete-bucket]",
  "requestParameters": {
    "bucketName": "fantasticlogs-cloudtrail",
    "Host": "fantasticlogs-cloudtrail.s3.us-east-1.amazonaws.com"
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 0
  },
  "requestID": "90000000-0000-4000-8000-000011001110",
  "eventID": "90000000-0000-4000-8000-000011001111",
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
    "clientProvidedHostHeader": "fantasticlogs-cloudtrail.s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteBucket API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucket.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
