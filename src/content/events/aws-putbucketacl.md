---
title: PutBucketAcl
description: "Replaces an S3 bucket ACL where ACLs are enabled."
tactics:
  - collection
techniques:
  - T1530
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; x-amz-acl and acl serialization require lab capture."
---

### Event

Sets the S3 bucket ACL. Bucket `READ` permission allows listing bucket objects; it does not grant `GetObject` access to every object. Object ACLs and bucket policies are evaluated separately. `Bucket owner enforced` Object Ownership disables ACLs and causes `PutBucketAcl` requests to fail. Block Public Access can reject or ignore public ACL permissions.

### Security Context

Unauthorized ACL changes may expose bucket listings or prepare collection (contextual T1530). Approved legacy access management also uses this API. A `public-read` bucket ACL is not proof that all object contents became public or were transferred to another account.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketAcl`. Check `errorCode`, `errorMessage`, and resulting bucket ACL state; `responseElements: null` does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket name, ARN, and owner account (retrieve S3 Object Ownership mode separately via `GetBucketOwnershipControls` or AWS Config; CloudTrail does not include it in `resources`). |
| `requestParameters.x-amz-acl`, `requestParameters.acl` | Canned or explicit grants; exact CloudTrail encoding varies by request format. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejections (`AccessControlListNotSupported`, Block Public Access blocks) from applied ACL updates. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target bucket, and timing with the approved workflow.
2. Recover the previous ACL and determine which grantees and permissions were added or removed.
3. Check Object Ownership, effective Block Public Access ([PutBucketPublicAccessBlock](/events/aws-putbucketpublicaccessblock/)), object ACLs, and [PutBucketPolicy](/events/aws-putbucketpolicy/) before assessing effective public exposure.
4. Correlate actual listing (`ListObjectsV2`) or [GetObject](/events/aws-getobject/) activity. Do not treat bucket listing permission as object read permission.

### Sample Event

**Synthetic scenario.** Draco sets the canned ACL `public-read` on `fantasticlogs-niffler-archive` in `us-west-2` using a long-term IAM user access key. Even if accepted and effective, this does not by itself make every object readable. Exact CloudTrail field presence and `x-amz-acl`/`acl` encoding remain unverified against a captured event.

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
  "eventTime": "2026-04-15T23:18:42Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketAcl",
  "awsRegion": "us-west-2",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-bucket-acl]",
  "requestParameters": {
    "bucketName": "fantasticlogs-niffler-archive",
    "Host": "fantasticlogs-niffler-archive.s3.us-west-2.amazonaws.com",
    "x-amz-acl": [
      "public-read"
    ],
    "acl": [
      ""
    ]
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101011110",
  "eventID": "90000000-0000-4000-8000-000101011111",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-niffler-archive"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-niffler-archive.s3.us-west-2.amazonaws.com"
  }
}
```

### Sources

- [PutBucketAcl API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAcl.html)
- [Access control list (ACL) overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)
- [Blocking public access to Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
