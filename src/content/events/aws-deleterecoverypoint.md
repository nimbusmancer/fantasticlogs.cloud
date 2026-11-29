---
title: DeleteRecoveryPoint
description: "Permanently deletes an AWS Backup recovery point from a backup vault."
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

Deletes a specific recovery point (`recoveryPointArn`) from an AWS Backup vault (`backupVaultName`). Recovery points protected by AWS Backup Vault Lock (in Compliance mode after the grace period) or a restrictive vault access policy reject deletion requests. Deleting a backup-managed recovery point removes the underlying managed EBS/RDS/EFS/DynamoDB backup copy.

### Security Context

Cloud ransomware operators routinely target AWS Backup vaults immediately before or alongside destructive encryption/deletion of production storage to prevent restoration (T1490 — Inhibit System Recovery and T1485 — Data Destruction). Because automated backup lifecycle expiration runs internally as an AWS service process rather than a customer CLI call, manual `DeleteRecoveryPoint` calls by IAM users or roles — especially in bursts — are extremely high-signal indicators of sabotage or unauthorized cleanup.

### Log Source

AWS CloudTrail management event with `eventSource: backup.amazonaws.com` and `eventName: DeleteRecoveryPoint`. Inspect `errorCode`, `errorMessage` (note `AccessDeniedException` on Vault Lock / vault policy blocks), `requestParameters.backupVaultName`, and `requestParameters.recoveryPointArn`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.backupVaultName` | Target AWS Backup vault containing the deleted recovery point. |
| `requestParameters.recoveryPointArn` | Specific deleted backup recovery point ARN (identifies service type such as EBS snapshot, RDS, EFS, or S3 backup). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; alert immediately on interactive users or non-backup roles deleting recovery points. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Backup Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish Vault Lock / vault-policy rejections from completed deletions. |

### What to Investigate

1. Confirm authorization immediately and count all `DeleteRecoveryPoint` calls by the same caller across all vaults and Regions.
2. Check whether the vault had AWS Backup Vault Lock or a vault access policy modified beforehand (`DeleteBackupVaultAccessPolicy`, `PutBackupVaultAccessPolicy`, `DeleteBackupVaultLockConfiguration`).
3. Correlate [DeleteBackupVault](/events/aws-deletebackupvault/), [DeleteSnapshot](/events/aws-deletesnapshot/), [DeleteDBInstance](/events/aws-deletedbinstance/), [DeleteObjects](/events/aws-deleteobjects/), and [ScheduleKeyDeletion](/events/aws-schedulekeydeletion/) for a broader ransomware or data-wiping sequence.
4. Inventory surviving cross-Region or cross-account logically air-gapped vault copies to verify remaining recovery options.

### Sample Event

**Synthetic scenario.** Draco deletes an EBS recovery point from `prod-central-backup-vault` using a long-term IAM user access key. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:06:18Z",
  "eventSource": "backup.amazonaws.com",
  "eventName": "DeleteRecoveryPoint",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/backup.delete-recovery-point",
  "requestParameters": {
    "backupVaultName": "prod-central-backup-vault",
    "recoveryPointArn": "arn:aws:ec2:us-east-1::snapshot/snap-0abcdef0123456789"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000250",
  "eventID": "90000000-0000-4000-8000-000200000251",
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

- [DeleteRecoveryPoint API](https://docs.aws.amazon.com/aws-backup/latest/devguide/API_DeleteRecoveryPoint.html)
- [AWS Backup Vault Lock](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html)
- [AWS Backup CloudTrail logging](https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
