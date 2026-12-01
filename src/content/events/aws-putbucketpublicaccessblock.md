---
title: PutBucketPublicAccessBlock
description: "Sets the four bucket-level S3 Block Public Access controls."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1530
  - T1686.001
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Sets `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`. These controls respectively reject public ACL writes, disregard public ACL grants, reject public policies, and restrict access under public policies. Effective settings incorporate stricter applicable account-level and access-point controls. Setting bucket flags to `false` neither grants access nor overrides stricter account-level settings.

### Security Context

Weakening Block Public Access impairs cloud storage public-access guardrails (`T1686.001`) and can prepare unauthorized collection (`T1530`, aligning with `PutAccountPublicAccessBlock` and Azure `storageAccounts/write`), while migration or public-asset hosting changes can be legitimate. A specific external-account grant is not necessarily classified as a public policy, so disabling Block Public Access is not a prerequisite for every cross-account grant.

### Log Source

CloudTrail management event with `eventSource: s3.amazonaws.com` and `eventName: PutBucketPublicAccessBlock`. The REST API is named `PutPublicAccessBlock`, while CloudTrail logs bucket-level changes as `PutBucketPublicAccessBlock` and account-level S3 Control changes as `PutAccountPublicAccessBlock` (also recorded under `eventSource: s3.amazonaws.com`). Check `errorCode`, `errorMessage`, and resulting effective settings.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `resources` | Target bucket ARN; inspect account-level and access-point controls too. |
| `requestParameters.PublicAccessBlockConfiguration` | Which of the four flags changed and their submitted values. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied attempts from updated configurations. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target bucket, and timing with the approved workflow.
2. Compare all four old and new boolean values and verify resulting effective restrictions including account-level S3 Block Public Access ([PutAccountPublicAccessBlock](/events/aws-putaccountpublicaccessblock/)).
3. Inspect actual ACL/policy grants and Object Ownership; determine whether exposure changed at all.
4. Correlate [PutBucketAcl](/events/aws-putbucketacl/), [PutBucketPolicy](/events/aws-putbucketpolicy/), and subsequent access without assuming every external grant was previously blocked.

### Sample Event

**Synthetic scenario.** Draco sets all four bucket-level Block Public Access flags to `false` on `fantasticlogs-niffler-archive` in `us-west-2` using a long-term IAM user access key. This does not independently establish public exposure, removed account-level protections, or successful external access. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T23:15:33Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketPublicAccessBlock",
  "awsRegion": "us-west-2",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-public-access-block]",
  "requestParameters": {
    "bucketName": "fantasticlogs-niffler-archive",
    "Host": "fantasticlogs-niffler-archive.s3.us-west-2.amazonaws.com",
    "publicAccessBlock": [
      ""
    ],
    "PublicAccessBlockConfiguration": {
      "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
      "BlockPublicAcls": false,
      "IgnorePublicAcls": false,
      "BlockPublicPolicy": false,
      "RestrictPublicBuckets": false
    }
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101100110",
  "eventID": "90000000-0000-4000-8000-000101100111",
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

- [PutPublicAccessBlock API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutPublicAccessBlock.html)
- [Blocking public access to Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
