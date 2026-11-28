---
title: DeleteSnapshot
description: "Deletes an EBS snapshot, subject to protection and retention controls."
tactics:
  - impact
techniques:
  - T1485
  - T1490
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes an owned EBS snapshot. A snapshot covered by a Recycle Bin retention rule is retained for recovery rather than immediately erased. Registered AMI root-snapshot dependencies and snapshot lock protection can block deletion; AWS Backup-managed recovery points require the AWS Backup deletion path. Deleting an incremental snapshot does not corrupt remaining snapshots or delete the source volume.

### Security Context

Unauthorized deletion can destroy a recovery point (T1485) or inhibit system recovery (T1490). Routine retention cleanup is common. An EC2 EBS snapshot is not an RDS-managed DB snapshot, and losing one copy does not establish that all recovery options are gone.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: DeleteSnapshot`. Check `errorCode`, `errorMessage`, and subsequent resource state; request acceptance is not always immediate completion, and a `null` response alone does not establish success or failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.snapshotId` | Owned EBS snapshot and recovery dependencies. |
| `responseElements`, `errorCode`, `errorMessage` | Accepted request versus blocked deletion; verify retained state separately. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, scope, and correlation identifiers. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target, and timing with the approved workflow. Review failed attempts separately.
2. Check ownership, retention policy, Recycle Bin, snapshot lock, AMI dependencies, and backup-management scope.
3. Confirm the actual snapshot state and remaining independent copies. A pending snapshot may finish before deletion takes effect.
4. Correlate [DeleteVolume](/events/aws-deletevolume/) and other backup changes; establish recovery impact before calling the loss irreversible.

### Sample Event

**Synthetic scenario.** Draco deletes a fictional EBS backup snapshot using a long-term IAM user access key. It is not an RDS-managed DB snapshot, and the sample does not show Recycle Bin retention or remaining copies. Exact CloudTrail field presence and response wrappers remain unverified against a captured event.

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
  "eventTime": "2026-04-15T21:05:14Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteSnapshot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.delete-snapshot",
  "requestParameters": {
    "snapshotId": "snap-0abcdef0123456789"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000011111100",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000011111100",
  "eventID": "90000000-0000-4000-8000-000011111101",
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

- [DeleteSnapshot API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteSnapshot.html)
- [Deleting an Amazon EBS snapshot](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-deleting-snapshot.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
