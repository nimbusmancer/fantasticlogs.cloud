---
title: DeleteFileSystem
description: "Deletes an EFS file system after mount-target and replication prerequisites are satisfied."
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - elasticfilesystem
tags: ["AWS", "elasticfilesystem"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes an Amazon EFS file system after all mount targets and any EFS replication configurations have been removed. The call is asynchronous; confirm deletion completion separately.

### Security Context

Unauthorized deletion destroys live shared file-system data (`T1485`), while planned decommissioning uses the same API. Check AWS Backup vaults and cross-Region replicas separately.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: elasticfilesystem.amazonaws.com` and `eventName: DeleteFileSystem`. Check `errorCode`/`errorMessage` (`FileSystemInUse` indicates mount targets remain).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.fileSystemId` | Target EFS file system ID (`fs-*`). |
| `errorCode`, `errorMessage` | Prerequisite (`FileSystemInUse`) or authorization failures (`responseElements: null` is normal on success). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |

### What to Investigate

1. Confirm the outcome and compare caller, file system, and timing with approved retirement plans.
2. Correlate preceding `DeleteMountTarget` and `DeleteReplicationConfiguration` events.
3. Inventory AWS Backup recovery points and correlate with [DeleteVolume](/events/aws-deletevolume/) if broader destructive activity occurred.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) requests deletion of EFS file system `fs-0123456789abcdef0`. Preceding mount-target cleanup and backup status are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T21:28:09Z",
  "eventSource": "elasticfilesystem.amazonaws.com",
  "eventName": "DeleteFileSystem",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/efs.delete-file-system",
  "requestParameters": {
    "fileSystemId": "fs-0123456789abcdef0"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011100000",
  "eventID": "90000000-0000-4000-8000-000011100001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "elasticfilesystem.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteFileSystem API](https://docs.aws.amazon.com/efs/latest/APIReference/API_DeleteFileSystem.html)
- [Logging Amazon EFS API calls with CloudTrail](https://docs.aws.amazon.com/efs/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
