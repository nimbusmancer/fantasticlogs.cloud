---
title: PutBucketPolicy
description: "Creates or replaces an S3 bucket resource policy."
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Replaces the complete S3 bucket policy, so inspect removed statements as well as additions. Cross-account delegation to an account root principal does not automatically authorize every identity in that account; caller-side IAM authorization, explicit denies, object ownership, Block Public Access, and KMS controls still apply. Granting access to a specific external account is not equivalent to anonymous public access.

### Security Context

Unauthorized external grants can prepare Transfer Data to Cloud Account (contextual `T1537`), while setting `"Principal": "*"` without restrictive conditions can expose cloud storage objects for anonymous collection (`T1530`, aligning with `PutBucketAcl`, `DeleteBucketPolicy`, and GCP `storage.setIamPermissions`). Normal cross-account integrations use the same API. A policy change alone does not prove object reads or bypass every IAM control.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketPolicy`. Check `errorCode`, `errorMessage`, and resulting bucket policy state; `responseElements: null` does not by itself indicate failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket ARN and owner account context. |
| `requestParameters.bucketPolicy` | Complete submitted policy document; inspect principals, actions, resources, and conditions. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish Block Public Access or permission rejections from applied policies. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target bucket, and timing with the approved workflow.
2. Compare prior and new statements — principals, actions, resources, conditions, and explicit denies (such as TLS or VPC endpoint restrictions removed).
3. Verify external-account ownership, caller-side authorization, and KMS/object-ownership constraints. Do not equate an account root ARN with all principals in that account being automatically allowed.
4. Correlate [GetObject](/events/aws-getobject/) and [CopyObject](/events/aws-copyobject/) from the newly authorized identities before claiming data transfer.

### Sample Event

**Synthetic scenario.** Draco submits a bucket policy granting `s3:GetObject` and `s3:ListBucket` to external account `555666661337` on `fantasticlogs-niffler-archive` in `us-west-2`, using a long-term IAM user access key. The sample does not show that account's IAM policies or any subsequent object access. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T23:39:21Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketPolicy",
  "awsRegion": "us-west-2",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-bucket-policy]",
  "requestParameters": {
    "bucketName": "fantasticlogs-niffler-archive",
    "Host": "fantasticlogs-niffler-archive.s3.us-west-2.amazonaws.com",
    "policy": [
      ""
    ],
    "bucketPolicy": {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Sid": "AllowExternalReadAccess",
          "Effect": "Allow",
          "Principal": {
            "AWS": "arn:aws:iam::555666661337:root"
          },
          "Action": [
            "s3:GetObject",
            "s3:ListBucket"
          ],
          "Resource": [
            "arn:aws:s3:::fantasticlogs-niffler-archive",
            "arn:aws:s3:::fantasticlogs-niffler-archive/*"
          ]
        }
      ]
    }
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101100100",
  "eventID": "90000000-0000-4000-8000-000101100101",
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

- [PutBucketPolicy API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketPolicy.html)
- [Blocking public access to Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
