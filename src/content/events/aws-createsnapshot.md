---
title: CreateSnapshot
description: "Starts creation of a point-in-time EBS volume snapshot."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1530
  - T1578.001
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Starts asynchronous creation of a point-in-time EBS volume snapshot. Encrypted volumes produce encrypted snapshots under the same KMS key. A `pending` status indicates snapshot creation has begun, not completed.

### Security Context

Unauthorized EBS snapshots can stage collection of sensitive disk contents (`T1530`) or allow an attacker to mount and inspect a volume copy offline without touching the running host or triggering host EDR (`T1578.001`). Scheduled backups and migrations use the same API routinely. Creation alone does not transfer data to another account.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateSnapshot`. Check `errorCode`/`errorMessage` (and `DryRunOperation`) and track the returned `snapshotId` through subsequent sharing, copy, or volume-creation events.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.volumeId`, `requestParameters.description` | Source EBS volume and caller-supplied description. |
| `responseElements.snapshotId`, `responseElements.encrypted`, `responseElements.kmsKeyId` | Created `snap-*` ID, encryption flag, and KMS key ARN. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected or dry-run calls from started snapshots. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target volume, and timing with approved backup automation (e.g., AWS Backup / DLM).
2. Resolve the EC2 instance attached to `requestParameters.volumeId`, its data sensitivity, and its KMS encryption key.
3. Correlate [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/), [SharedSnapshotCopyInitiated](/events/aws-sharedsnapshotcopyinitiated/), [SharedSnapshotVolumeCreated](/events/aws-sharedsnapshotvolumecreated/), and KMS `PutKeyPolicy` / `CreateGrant` events for external sharing.
4. Check for EBS Direct APIs (`ebs:ListSnapshotBlocks` / [GetSnapshotBlock](/events/aws-getsnapshotblock/)) if investigating direct block-level exfiltration without mounting a volume—noting that EBS Direct APIs (`eventSource: ebs.amazonaws.com`) are opt-in CloudTrail Data Events (`resources.type = AWS::EC2::Snapshot`) disabled by default on management-event trails and Event history, and reads performed by an external recipient account on a shared snapshot are logged only in the caller's account.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) initiates a snapshot (`snap-0123456789abcdef0`) of encrypted volume `vol-0123456789abcdef0` (`status: "pending"`). No external sharing or volume mount is shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T01:05:09Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateSnapshot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-snapshot",
  "requestParameters": {
    "volumeId": "vol-0123456789abcdef0",
    "description": "Daily Backup"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000010100000",
    "snapshotId": "snap-0123456789abcdef0",
    "volumeId": "vol-0123456789abcdef0",
    "ownerId": "555123456789",
    "volumeSize": 500,
    "description": "Daily Backup",
    "encrypted": true,
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001",
    "status": "pending",
    "startTime": "Apr 16, 2026, 1:05:09 AM",
    "progress": "0%"
  },
  "requestID": "90000000-0000-4000-8000-000010100000",
  "eventID": "90000000-0000-4000-8000-000010100001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [CreateSnapshot API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSnapshot.html)
- [Logging Amazon EC2 API calls with CloudTrail](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1578.001](https://attack.mitre.org/techniques/T1578/001/)
