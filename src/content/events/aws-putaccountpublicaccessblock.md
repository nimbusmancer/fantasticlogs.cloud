---
title: PutAccountPublicAccessBlock
description: "Modifies the four account-wide Amazon S3 Block Public Access guardrails via S3 Control."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1530
  - T1686.001
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact S3 Control eventSource and requestParameters nesting require lab capture."
---

### Event

Sets the four **account-level** Amazon S3 Block Public Access controls (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`) across **every** S3 bucket and access point in the AWS account. The underlying REST/CLI operation is S3 Control `PutPublicAccessBlock` (requiring IAM permission `s3:PutAccountPublicAccessBlock`), while CloudTrail logs the event name `PutAccountPublicAccessBlock`.

### Security Context

Unlike bucket-level `PutBucketPublicAccessBlock`, weakening account-level S3 Block Public Access immediately lowers the access boundary for every bucket in the entire AWS account — potentially exposing legacy buckets that already had public ACLs or policies suppressed by the account-level override (`T1686.001` — Disable or Modify Cloud Firewall and `T1530` — Data from Cloud Storage, aligning with bucket-level `PutBucketPublicAccessBlock` and Azure `storageAccounts/write`). Disabling account-level public-access protection is rare in production accounts and warrants high-priority alerting.

### Log Source

AWS CloudTrail management event with `eventName: PutAccountPublicAccessBlock` (invoked via S3 Control `s3-control.<region>.amazonaws.com`, typically logged under `eventSource: s3.amazonaws.com`). Inspect `requestParameters.PublicAccessBlockConfiguration`, `errorCode`, and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `recipientAccountId`, `requestParameters.Host` | Target 12-digit AWS account whose global S3 Block Public Access settings changed (S3 Control receives the account ID via the `x-amz-account-id` header and `<accountId>.s3-control.<region>.amazonaws.com` host prefix rather than a `requestParameters.accountId` body field). |
| `requestParameters.PublicAccessBlockConfiguration` | Submitted values for `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, S3 Control Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish SCP/Organizations S3 Block Public Access denials (`AccessDenied`) from applied changes. |

### What to Investigate

1. Confirm authorization immediately and compare all four boolean flags against the account security baseline.
2. Audit every bucket in the account for existing public ACLs or bucket policies that may have silently become effective once the account-level override was disabled.
3. Correlate nearby [PutBucketPublicAccessBlock](/events/aws-putbucketpublicaccessblock/), [PutBucketPolicy](/events/aws-putbucketpolicy/), [PutBucketAcl](/events/aws-putbucketacl/), and [GetObject](/events/aws-getobject/) calls.
4. Re-enable account-level S3 Block Public Access immediately if unauthorized, and consider enforcing it via AWS Organizations declarative policies or SCPs.

### Sample Event

**Synthetic scenario.** Draco sets all four account-level S3 Block Public Access flags to `false` on account `555123456789` via `s3control put-public-access-block` using a long-term IAM user access key. Exact `eventSource` (`s3.amazonaws.com` vs. `s3control.amazonaws.com`) and XML-decoded `PublicAccessBlockConfiguration` nesting remain unverified against a captured event.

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
  "eventTime": "2026-04-15T23:14:18Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutAccountPublicAccessBlock",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3control.put-public-access-block]",
  "requestParameters": {
    "Host": "555123456789.s3-control.us-east-1.amazonaws.com",
    "PublicAccessBlockConfiguration": {
      "xmlns": "http://awss3control.amazonaws.com/doc/2018-08-20/",
      "BlockPublicAcls": false,
      "IgnorePublicAcls": false,
      "BlockPublicPolicy": false,
      "RestrictPublicBuckets": false
    }
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000270",
  "eventID": "90000000-0000-4000-8000-000200000271",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "555123456789.s3-control.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [PutPublicAccessBlock API (S3 Control)](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_PutPublicAccessBlock.html)
- [Blocking public access to Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
