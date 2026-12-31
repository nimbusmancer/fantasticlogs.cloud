---
title: GetSnapshotBlock
description: "Reads raw 512 KiB data blocks directly from an Amazon EBS snapshot using EBS Direct APIs without creating a volume or launching an EC2 instance."
tactics:
  - collection
techniques:
  - T1530
csp: AWS
service: AWS - EBS
tags: ["AWS", "EBS", "Snapshots"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; CloudTrail EBS Data Event requestParameters and checksum fields await lab capture."
---

### Event

Reads a specific 512 KiB data block (`blockIndex`, `blockToken`) directly from an Amazon EBS snapshot over HTTPS using EBS Direct APIs (`ebs:GetSnapshotBlock`), typically driven by an initial `ListSnapshotBlocks` or `ListChangedBlocks` enumeration call. Unlike traditional snapshot theft—which requires creating an EBS volume and attaching it to an EC2 instance—EBS Direct APIs stream raw disk contents directly to any client holding IAM read permissions (`ebs:ListSnapshotBlocks`, `ebs:GetSnapshotBlock`, plus `kms:Decrypt` if encrypted).

### Security Context

EBS Direct APIs enable stealthy, serverless, high-speed disk exfiltration (`T1530`) that leaves zero EC2 instance, volume-attachment, or VPC Flow Log footprint. Attackers with `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock` (or `ReadOnlyAccess` / backup-tool roles) can download an entire Domain Controller, database, or application server snapshot directly from outside AWS using tools like `coldsnap` or custom Python scripts. Because EBS Direct API calls are **CloudTrail Data Events** and are **disabled by default**, organizations that do not explicitly log `AWS::EC2::Snapshot` data events are blind to this exfiltration path—and note that if an EBS snapshot is shared with an external AWS account via `ModifySnapshotAttribute`, EBS Direct API reads performed by that external account are logged **only in the caller's account**, never in the snapshot owner's CloudTrail. Legitimate backup/DR vendors (Veeam, Druva, Rubrik, Clumio) and forensic acquisition tools also call `ListSnapshotBlocks` and `GetSnapshotBlock` heavily.

### Log Source

AWS CloudTrail **Data Events** (`managementEvent: false`, `eventCategory: Data`) with `eventSource: ebs.amazonaws.com` and `eventName: GetSnapshotBlock` (monitor alongside `ListSnapshotBlocks` and `ListChangedBlocks`). **Not enabled by default:** requires a CloudTrail advanced event selector matching `resources.type = AWS::EC2::Snapshot` (EBS Direct API data events use `AWS::EC2::Snapshot`, not `AWS::EBS::Snapshot`, and `resources[].ARN` omits the account ID segment: `arn:aws:ec2:<region>::snapshot/<snapshot-id>`). Cross-account reads of a shared snapshot are recorded only in the **caller's** CloudTrail, never in the snapshot owner's account.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Identifies direct block download (`GetSnapshotBlock`; correlate with preceding `ListSnapshotBlocks` / `ListChangedBlocks`). |
| `requestParameters.snapshotId` | Target EBS snapshot ID being read block-by-block. |
| `requestParameters.blockIndex` | 512 KiB block offset retrieved; high sequential counts indicate full-disk extraction. |
| `userIdentity.arn` | IAM principal streaming snapshot data; distinguish authorized backup-vendor cross-account roles from interactive users. |
| `sourceIPAddress` | Client IP downloading blocks; alert on external non-AWS/non-vendor IPs. |
| `userAgent` | Client tooling signature (for example, `coldsnap`, `Boto3`, or `aws-cli`). |

### What to Investigate

1. Aggregate `GetSnapshotBlock` call counts per `userIdentity.arn`, `sourceIPAddress`, and `requestParameters.snapshotId`—thousands of sequential `blockIndex` reads confirm bulk disk extraction.
2. Check whether the snapshot was freshly created right beforehand via [CreateSnapshot](/events/aws-createsnapshot/) or shared via [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/)—remembering that if your snapshot was shared *outbound* to an external account, external `GetSnapshotBlock` calls will **not** appear in your own CloudTrail (rely on `ModifySnapshotAttribute` and KMS `Decrypt` logs for outbound-sharing visibility).
3. Verify whether the snapshot was KMS-encrypted and correlate `kms:Decrypt` calls by the same principal, as well as whether the caller matches an approved backup-vendor role.
4. Inspect the source EC2 instance/volume behind `snapshotId` to assess exposed credentials (`ntds.dit`, SSH keys, application secrets, database files) and rotate affected secrets.

### Sample Event

**Synthetic scenario.** Draco streams block `0` of snapshot `snap-0abcdef0123456789` from an external IP using Boto3 over EBS Direct APIs. Exact CloudTrail Data Event field serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:14:09Z",
  "eventSource": "ebs.amazonaws.com",
  "eventName": "GetSnapshotBlock",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "Boto3/1.35.42 Python/3.12.7 Linux/6.8.0-1015-cloud-amd64 Botocore/1.35.42",
  "requestParameters": {
    "snapshotId": "snap-0abcdef0123456789",
    "blockIndex": 0,
    "blockToken": "<synthetic-block-token>"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000001",
  "eventID": "90000000-0000-4000-8000-000300000002",
  "readOnly": true,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::EC2::Snapshot",
      "ARN": "arn:aws:ec2:us-east-1::snapshot/snap-0abcdef0123456789"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ebs.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon EBS Direct APIs: GetSnapshotBlock](https://docs.aws.amazon.com/ebs/latest/APIReference/API_GetSnapshotBlock.html)
- [Logging Amazon EBS API calls with AWS CloudTrail](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-api-rec-cloudtrail.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
