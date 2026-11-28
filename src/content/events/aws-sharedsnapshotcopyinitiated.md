---
title: SharedSnapshotCopyInitiated
description: "AWS service event notifying a snapshot owner that an external account initiated a copy of a shared EBS snapshot."
tactics:
  - exfiltration
techniques:
  - T1537
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact serviceEventDetails fields require lab capture."
---

### Event

AWS emits `SharedSnapshotCopyInitiated` in the **snapshot owner's** CloudTrail as an `AwsServiceEvent` (not a customer-callable API) when another AWS account initiates a copy of an EBS snapshot shared with it. Copy initiation does not guarantee copy completion. Correlate account and snapshot evidence with the consuming account's `CopySnapshot` record where available.

### Security Context

Unexpected external consumption of a shared snapshot provides strong owner-side evidence of Transfer Data to Cloud Account (T1537). Approved cross-account backup, DR, and AMI/image distribution workflows generate the same notification. Do not infer individual caller identity in the external account or complete data extraction from this service notification alone.

### Log Source

CloudTrail AWS service event (`eventType: AwsServiceEvent`) with `eventSource: ec2.amazonaws.com` and `eventName: SharedSnapshotCopyInitiated`, delivered to the snapshot owner's account (`recipientAccountId`) in the snapshot's Region.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.accountId` | External consuming AWS account (`type: AWSAccount`) that initiated the copy. |
| `serviceEventDetails`, `serviceEventDetails.snapshotId` | Shared EBS snapshot identifier and additional service metadata; exact field set requires lab capture. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID` | Timeline, snapshot Region, snapshot-owner account, and correlation ID. |

### What to Investigate

1. Identify the external consuming account (`userIdentity.accountId`) and compare it with approved cross-account backup or partner accounts.
2. Resolve the shared snapshot (`serviceEventDetails.snapshotId`), its originating volume ([CreateSnapshot](/events/aws-createsnapshot/)), encryption/KMS key, and prior [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/) sharing changes.
3. Correlate [SharedSnapshotVolumeCreated](/events/aws-sharedsnapshotvolumecreated/) and, if the external account is within your organization, its `CopySnapshot` event.
4. Revoke unauthorized snapshot sharing (`ModifySnapshotAttribute` removal) and KMS key access immediately if exfiltration is confirmed.

### Sample Event

**Synthetic scenario.** A minimal synthetic owner-side `AwsServiceEvent` notifies account `555123456789` that external account `555666661337` initiated a copy of shared snapshot `snap-0123456789abcdef0`. Unverified directional fields inside `serviceEventDetails` are intentionally omitted pending lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AWSAccount",
    "accountId": "555666661337",
    "invokedBy": "AWS Internal"
  },
  "eventTime": "2026-04-15T20:38:54Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "SharedSnapshotCopyInitiated",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "AWS Internal",
  "userAgent": "AWS Internal",
  "serviceEventDetails": {
    "snapshotId": "snap-0123456789abcdef0"
  },
  "eventID": "90000000-0000-4000-8000-000110101111",
  "readOnly": false,
  "eventType": "AwsServiceEvent",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management"
}
```

### Sources

- [Share an Amazon EBS snapshot](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
