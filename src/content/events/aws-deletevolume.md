---
title: DeleteVolume
description: "Deletes an available EBS volume without deleting its snapshots."
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes an EBS volume in the `available` state; an attached volume must first be detached. Deletion removes the volume, not snapshots already made from it. Verify completion and recovery copies separately.

### Security Context

Unauthorized volume deletion can destroy data (T1485); approved storage cleanup is routine. The request does not show whether the volume was a root device, whether an instance was terminated, or whether a usable backup exists.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: DeleteVolume`. Check `errorCode`, `errorMessage`, and subsequent resource state; request acceptance is not always completion, and a `null` response alone does not establish success or failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.volumeId` | Target volume; recover state, attachments, and snapshot lineage. |
| `responseElements`, `errorCode`, `errorMessage` | Deletion outcome rather than proof of total data loss. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, scope, and correlation identifiers. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target, and timing with the approved workflow. Review failed attempts separately.
2. Recover prior attachments, current state, ownership, and the approved deletion task.
3. Identify snapshots, replicas, and application-level backups without assuming they are usable until verified.
4. Correlate detachment, [DeleteSnapshot](/events/aws-deletesnapshot/), and [TerminateInstances](/events/aws-terminateinstances/) only if history shows them. Volume deletion does not prove those occurred.

### Sample Event

**Synthetic scenario.** Draco deletes a fictional `available` EBS volume using a long-term IAM user access key. Its former root-volume role and any preceding termination are not established by this record. Exact CloudTrail field presence and response wrappers remain unverified against a captured event.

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
  "eventTime": "2026-04-15T21:09:42Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteVolume",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.delete-volume",
  "requestParameters": {
    "volumeId": "vol-0fedcba9876543210"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000100001000",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000100001000",
  "eventID": "90000000-0000-4000-8000-000100001001",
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

- [DeleteVolume API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteVolume.html)
- [Delete an Amazon EBS volume](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-deleting-volume.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
