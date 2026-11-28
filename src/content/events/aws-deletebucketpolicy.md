---
title: DeleteBucketPolicy
description: Removes an S3 bucket policy without resetting other access controls.
tactics:
  - collection
techniques:
  - T1530
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Removes an S3 bucket’s resource-based policy without altering IAM identity policies, Block Public Access, ACLs, or KMS policies. Deleting explicit `Deny` statements (such as VPC-endpoint or TLS-only restrictions) can broaden access where another Allow exists, while deleting `Allow` statements can break cross-account or service delivery.

### Security Context

Unauthorized bucket-policy removal can strip protective `Deny` guardrails prior to data collection (`T1530`); approved policy replacement uses the same API. Recover the prior policy from AWS Config or IaC before concluding access widened.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: s3.amazonaws.com` and `eventName: DeleteBucketPolicy`. Search the bucket's Region in Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket whose policy was removed. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and client context; compare against approved changes. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from completed policy removal (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm approval and inspect errors. Recover the prior bucket policy from AWS Config or IaC history.
2. Separate removed `Allow` statements from removed `Deny` guardrails (such as `aws:SourceVpce`, `aws:SecureTransport`, or IP restrictions).
3. Correlate with [PutBucketPolicy](/events/aws-putbucketpolicy/), [PutBucketPublicAccessBlock](/events/aws-putbucketpublicaccessblock/), and S3 data-event [GetObject](/events/aws-getobject/) / [CopyObject](/events/aws-copyobject/) activity.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) removes the bucket policy on `fantasticlogs-niffler-archive`. The deleted policy statements are not logged in this event and must be recovered separately. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:14:02Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "DeleteBucketPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.delete-bucket-policy]",
  "requestParameters": {
    "bucketName": "fantasticlogs-niffler-archive",
    "Host": "fantasticlogs-niffler-archive.s3.us-east-1.amazonaws.com",
    "policy": ""
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 0
  },
  "requestID": "90000000-0000-4000-8000-000011010000",
  "eventID": "90000000-0000-4000-8000-000011010001",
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
    "clientProvidedHostHeader": "fantasticlogs-niffler-archive.s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteBucketPolicy API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketPolicy.html)
- [Bucket policies](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-policies.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Cross-account evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
