---
title: DeleteTable
description: "Permanently deletes an Amazon DynamoDB table and all of its items and indexes."
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - DynamoDB
tags: ["AWS", "DynamoDB"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Permanently deletes an Amazon DynamoDB table (`tableName`) along with all stored items and local/global secondary indexes (unless deletion protection is enabled via `deletionProtectionEnabled: true`, which requires a prior `UpdateTable` call to disable). `DeleteTable` does **not** delete existing on-demand (`USER`) backups (which require separate `dynamodb:DeleteBackup` or AWS Backup `DeleteRecoveryPoint` calls). When Point-in-Time Recovery (PITR) is enabled at deletion time, DynamoDB automatically captures an immutable 35-day `SYSTEM` backup (`<table-name>$DeletedTableBackup`) that **cannot** be manually deleted via `dynamodb:DeleteBackup`; to prevent that system backup, an adversary must call `UpdateContinuousBackups` (`pointInTimeRecoveryEnabled: false`) before `DeleteTable`.

### Security Context

Deleting production DynamoDB tables—often preceded by `ExportTableToPointInTime` for extortion, `UpdateTable` disabling deletion protection, and companion `DeleteBackup` / `DeleteRecoveryPoint` calls wiping snapshots—is a high-impact data-destruction operation (`T1485`). While ephemeral dev/test environments regularly tear down tables via Terraform/CloudFormation, any `DeleteTable` call in a production account outside an approved release pipeline is a critical alert.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: dynamodb.amazonaws.com` and `eventName: DeleteTable` (also monitor `UpdateContinuousBackups` disabling PITR, `DeleteBackup`, and `UpdateTable` toggling `deletionProtectionEnabled: false`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.tableName` | Name of the deleted DynamoDB table. |
| `responseElements.tableDescription.itemCount` | Approximate item count and `tableSizeBytes` destroyed at deletion time. |
| `responseElements.tableDescription.tableStatus` | Transitions to `DELETING` upon accepted destruction request. |
| `userIdentity.arn` | IAM principal deleting the table; distinguish IaC pipelines from unexpected interactive actors. |
| `sourceIPAddress` | Source IP issuing the deletion; correlate with `userAgent`. |
| `awsRegion` | Affected AWS Region (watch for multi-Region Global Table replica wipes). |

### What to Investigate

1. Check immediately for preceding `UpdateTable` (`deletionProtectionEnabled: false`), `UpdateContinuousBackups` (`pointInTimeRecoveryEnabled: false`), [ExportTableToPointInTime](/events/aws-exporttabletopointintime/) (extortion staging), and companion `dynamodb:DeleteBackup` calls against user-created on-demand backups.
2. Correlate across other destructive impact signals by the same caller: [DeleteRecoveryPoint](/events/aws-deleterecoverypoint/), [DeleteBackupVault](/events/aws-deletebackupvault/), [DeleteDBInstance](/events/aws-deletedbinstance/), [DeleteObjects](/events/aws-deleteobjects/), and [ScheduleKeyDeletion](/events/aws-schedulekeydeletion/).
3. Check whether DynamoDB automatically captured a 35-day `SYSTEM` backup (`<table-name>$DeletedTableBackup`, created automatically if PITR remained enabled at deletion time—`SYSTEM` backups cannot be deleted via `dynamodb:DeleteBackup`, so check `ListBackups` and inspect for prior `UpdateContinuousBackups` disabling PITR) as well as remaining `USER` backups or AWS Backup recovery points.
4. Enable `deletionProtectionEnabled: true` on all production DynamoDB tables and restrict `dynamodb:DeleteTable` / `DeleteBackup` via SCPs.

### Sample Event

**Synthetic scenario.** Draco deletes the `prod-customer-sessions` DynamoDB table (`itemCount: 418920`) via AWS CLI immediately after exporting its contents. Exact CloudTrail `responseElements` serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:56:02Z",
  "eventSource": "dynamodb.amazonaws.com",
  "eventName": "DeleteTable",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/dynamodb.delete-table",
  "requestParameters": {
    "tableName": "prod-customer-sessions"
  },
  "responseElements": {
    "tableDescription": {
      "tableName": "prod-customer-sessions",
      "tableStatus": "DELETING",
      "itemCount": 418920,
      "tableSizeBytes": 289406976,
      "tableArn": "arn:aws:dynamodb:us-east-1:555123456789:table/prod-customer-sessions"
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000131",
  "eventID": "90000000-0000-4000-8000-000300000132",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "dynamodb.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon DynamoDB API: DeleteTable](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteTable.html)
- [Logging Amazon DynamoDB API calls with AWS CloudTrail](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/logging-using-cloudtrail.html)
- [Point-in-time recovery for DynamoDB](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/PointInTimeRecovery_Howitworks.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
