---
title: ListBuckets
description: "Returns a list of all Amazon S3 buckets owned by the authenticated sender's AWS account."
tactics:
  - discovery
techniques:
  - T1580
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Lists S3 buckets owned by the calling AWS account (optionally filtered by `bucket-region`—which requires calling that Region's regional S3 endpoint rather than the global `us-east-1` endpoint—or `prefix`). Unlike object-level `ListObjectsV2` (a Data event), `ListBuckets` is a **management event** recorded by default when Read management events are enabled.

### Security Context

`ListBuckets` is one of the first enumeration calls attackers run after compromising AWS credentials to map data lakes, backup buckets, Terraform state buckets, and CloudTrail log buckets (T1580 — Cloud Infrastructure Discovery). Console browsing and storage administration also generate `ListBuckets` routinely, so high-signal detections pair it with anomalous callers, external-IP workload roles, or immediate bucket-policy/object-access follow-up.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: s3.amazonaws.com` and `eventName: ListBuckets`. Write-only CloudTrail trails do not record `ListBuckets`; ensure Read or All management events are enabled. Requests sent to the global S3 endpoint (`s3.amazonaws.com`) log with `awsRegion: us-east-1`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and client fingerprint; watch for EC2/Lambda roles or automated scripts enumerating buckets. |
| `requestParameters.Host`, `requestParameters["bucket-region"]`, `requestParameters.prefix` | S3 endpoint queried and any optional kebab-case Region (`bucket-region`) or `prefix` query filters. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, recording Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDenied` probing from successful bucket inventory enumeration. |

### What to Investigate

1. Compare `userIdentity`, `sourceIPAddress`, and `userAgent` against normal bucket-listing principals.
2. Pivot forward in time on `userIdentity.accessKeyId` for bucket configuration discovery (`GetBucketPolicy`, `GetBucketAcl`), policy/replication tampering ([PutBucketPolicy](/events/aws-putbucketpolicy/), [PutBucketReplication](/events/aws-putbucketreplication/)), or S3 Data events ([GetObject](/events/aws-getobject/), [CopyObject](/events/aws-copyobject/), [DeleteObjects](/events/aws-deleteobjects/)).
3. Correlate with other early-stage discovery calls ([GetCallerIdentity](/events/aws-getcalleridentity/), [DescribeInstances](/events/aws-describeinstances/), [ListSecrets](/events/aws-listsecrets/)).
4. Verify whether workload roles that only need access to a single bucket are over-permissioned with `s3:ListAllMyBuckets`.

### Sample Event

**Synthetic scenario.** Draco lists all S3 buckets in account `555123456789` using a long-term IAM user access key via AWS CLI v2. Optional `bucket-region` and `prefix` filters were not supplied in this request (leaving only `Host` in `requestParameters`), and the record does not reveal which bucket names existed or whether objects were subsequently accessed. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T18:48:04Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "ListBuckets",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.list-buckets]",
  "requestParameters": {
    "Host": "s3.us-east-1.amazonaws.com"
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 1248
  },
  "requestID": "90000000-0000-4000-8000-000200000030",
  "eventID": "90000000-0000-4000-8000-000200000031",
  "readOnly": true,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ListBuckets API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1580](https://attack.mitre.org/techniques/T1580/)
