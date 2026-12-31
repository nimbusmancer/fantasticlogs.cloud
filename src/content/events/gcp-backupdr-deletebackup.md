---
title: BackupDR.DeleteBackup
description: "Permanently deletes a backup stored in a Google Cloud Backup and DR Service backup vault."
tactics:
  - impact
techniques:
  - T1490
  - T1485
csp: GCP
service: GCP - Backup and DR
tags: ["GCP", "Backup and DR", "Backup", "Ransomware"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Backup and DR API & Cloud Audit Logs docs; MITRE ATT&CK v19.1). Sample is synthetic; BackupDR.DeleteBackup and DeleteBackupVault LRO request serialization awaits lab capture."
---

### Event

Permanently deletes a stored workload backup (`google.cloud.backupdr.v1.BackupDR.DeleteBackup`, requiring the `backupdr.bvbackups.delete` IAM permission) inside a Google Cloud Backup and DR Service backup vault (`backupVaults/<vault>/dataSources/<ds>/backups/<backup>`). Companion `google.cloud.backupdr.v1.BackupDR.DeleteBackupVault` deletes an emptied backup vault outright. Backups protected by a Backup Vault's **minimum enforced retention period** (immutable vault lock) reject premature deletion requests until the retention period expires.

### Security Context

Deleting Backup and DR backups and vaults is GCP's direct ransomware recovery-inhibition equivalent (`T1490`, `T1485`) to AWS Backup `DeleteRecoveryPoint` / `DeleteBackupVault` and Azure Backup `backupProtectedItems/delete`. Because Backup and DR expires old backups automatically via retention policies rather than manual user CLI calls, **any** interactive `DeleteBackup` or `DeleteBackupVault` event—especially in bursts across multiple data sources—is an urgent ransomware/sabotage alert.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: backupdr.googleapis.com` and `protoPayload.methodName: google.cloud.backupdr.v1.BackupDR.DeleteBackup` (monitor alongside `DeleteBackupVault`, `UpdateBackupVault`, and `DeleteBackupPlan`). Because `DeleteBackup` is a Long-Running Operation (LRO) returning a `google.longrunning.Operation`, it emits paired start (`operation.first: true`) and completion (`operation.last: true`) entries sharing `operation.id` (`operation.producer: "backupdr.googleapis.com"`); correlate to `operation.last: true` to confirm whether deletion succeeded or was rejected by a vault retention lock.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Permanent backup destruction (`google.cloud.backupdr.v1.BackupDR.DeleteBackup`; also watch `DeleteBackupVault`). |
| `protoPayload.resourceName` | Exact backup vault, protected data source (VM/database), and deleted backup ID. |
| `protoPayload.authorizationInfo` | Checked IAM permission (`backupdr.bvbackups.delete`) and grant result. |
| `protoPayload.authenticationInfo.principalEmail` | Principal destroying backups; alert immediately on interactive users or compromised admins. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the deletion; correlate with `callerSuppliedUserAgent`. |
| `protoPayload.status` | `google.rpc.Status` integer `code` (`0` or omitted on success; integer `9` for `FAILED_PRECONDITION` when an immutable-vault retention lock blocks deletion—do not compare against string `"FAILED_PRECONDITION"`). |
| `operation.id`, `operation.first` | LRO correlation ID (`operation.producer: "backupdr.googleapis.com"`); follow to `operation.last: true` to verify final deletion outcome. |
| `timestamp` | Timeline marker to spot automated multi-backup deletion loops. |

### What to Investigate

1. Confirm authorization immediately, follow `operation.id` to its `operation.last: true` completion record to verify whether deletion completed or failed (`status.code == 9`), and aggregate all `DeleteBackup`, `DeleteBackupVault`, and `UpdateBackupVault` calls by `principalEmail` across the organization.
2. Correlate parallel destructive/anti-recovery events: [storage.buckets.update](/events/gcp-storage-buckets-update/), [cloudsql.backupRuns.delete](/events/gcp-cloudsql-backupruns-delete/), [compute.snapshots.delete](/events/gcp-compute-snapshots-delete/), [compute.instances.delete](/events/gcp-compute-instances-delete/), and [DestroyCryptoKeyVersion](/events/gcp-cloudkms-destroycryptokeyversion/).
3. Verify whether immutable `backupMinimumEnforcedRetentionDuration` blocked deletion or whether secondary cross-region backup vaults retain clean restore points.
4. Enforce immutable Backup Vault minimum enforced retention periods and separate Backup Vault projects under dedicated break-glass IAM controls.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` initiates manual deletion (`operation.first: true`) of Compute Engine backup `bkp-20260415-full` from `prod-central-vault` via `gcloud backup-dr backups delete`. Completion (`operation.last: true`) is not shown in this start record. Exact LRO `request` serialization remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.backup-dr.backups.delete python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T11:01:09.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "backupdr.googleapis.com",
    "methodName": "google.cloud.backupdr.v1.BackupDR.DeleteBackup",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/backupVaults/prod-central-vault/dataSources/ds-vm-prod-01/backups/bkp-20260415-full",
        "permission": "backupdr.bvbackups.delete",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/backupVaults/prod-central-vault/dataSources/ds-vm-prod-01/backups/bkp-20260415-full",
    "request": {
      "@type": "type.googleapis.com/google.cloud.backupdr.v1.DeleteBackupRequest",
      "name": "projects/fantasticlogs-prod/locations/us-central1/backupVaults/prod-central-vault/dataSources/ds-vm-prod-01/backups/bkp-20260415-full"
    },
    "status": {}
  },
  "insertId": "evt030000000020",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.backupdr.v1.BackupDR.DeleteBackup",
      "service": "backupdr.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T11:01:09.360000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "projects/fantasticlogs-prod/locations/us-central1/operations/operation-1776337269360-synthetic-bdr-0020",
    "producer": "backupdr.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T11:01:09.880000Z"
}
```

### Sources

- [Google Cloud Backup and DR API: backups.delete](https://cloud.google.com/backup-disaster-recovery/docs/reference/rest/v1/projects.locations.backupVaults.dataSources.backups/delete)
- [Google Cloud Backup and DR: Backup vaults overview](https://cloud.google.com/backup-disaster-recovery/docs/concepts/backup-vault)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
