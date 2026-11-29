---
title: DeleteBackupVault
description: "Deletes an empty AWS Backup vault after its recovery points have been removed."
tactics:
  - impact
techniques:
  - T1490
  - T1485
csp: AWS
service: AWS - Backup
tags: ["AWS", "Backup"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes the specified AWS Backup vault (`backupVaultName`). A vault must be empty before deletion — if recovery points remain inside, the request fails with `InvalidRequestException`. Deleting a vault also removes its vault access policy and notification configuration, and breaks any backup plans targeting that vault name.

### Security Context

In cloud ransomware and destructive-sabotage incidents, `DeleteBackupVault` follows a burst of `DeleteRecoveryPoint` calls to dismantle recovery infrastructure and halt future scheduled backups (T1490 — Inhibit System Recovery and T1485 — Data Destruction). Decommissioning unused test vaults can legitimately trigger this event, so validate against change records and inspect preceding recovery-point deletions.

### Log Source

AWS CloudTrail management event with `eventSource: backup.amazonaws.com` and `eventName: DeleteBackupVault`. Check `errorCode` and `errorMessage` (failed attempts on non-empty or locked vaults are themselves high-signal ransomware warnings).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.backupVaultName` | Deleted AWS Backup vault name; recover its prior vault policy, lock status, and backup-plan references. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Backup Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `InvalidRequestException` (non-empty vault) or `AccessDeniedException` from completed deletion. |

### What to Investigate

1. Confirm authorization immediately and search prior CloudTrail logs for [DeleteRecoveryPoint](/events/aws-deleterecoverypoint/) bursts targeting `requestParameters.backupVaultName`.
2. Identify every AWS Backup plan referencing the deleted vault so scheduled backups do not silently fail.
3. Correlate concurrent destructive events across storage and encryption keys ([DeleteSnapshot](/events/aws-deletesnapshot/), [DeleteBucket](/events/aws-deletebucket/), [ScheduleKeyDeletion](/events/aws-schedulekeydeletion/)).
4. Verify surviving backups in independent cross-account or logically air-gapped vaults.

### Sample Event

**Synthetic scenario.** Draco deletes `prod-central-backup-vault` after emptying its recovery points, using a long-term IAM user access key. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:08:02Z",
  "eventSource": "backup.amazonaws.com",
  "eventName": "DeleteBackupVault",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/backup.delete-backup-vault",
  "requestParameters": {
    "backupVaultName": "prod-central-backup-vault"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000260",
  "eventID": "90000000-0000-4000-8000-000200000261",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "backup.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteBackupVault API](https://docs.aws.amazon.com/aws-backup/latest/devguide/API_DeleteBackupVault.html)
- [AWS Backup CloudTrail logging](https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
