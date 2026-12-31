---
title: cloudsql.backupRuns.delete
description: "Permanently deletes a Google Cloud SQL automated or on-demand database backup run."
tactics:
  - impact
techniques:
  - T1490
  - T1485
csp: GCP
service: GCP - Cloud SQL
tags: ["GCP", "Cloud SQL", "Backup", "Ransomware"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud SQL Admin API & Backup docs; MITRE ATT&CK v19.1). Sample is synthetic; cloudsql.backupRuns.delete LRO request fields await lab capture."
---

### Event

Permanently deletes an automated or on-demand backup run (`request.id`) from a Google Cloud SQL instance (`cloudsql.backupRuns.delete`). Companion `cloudsql.instances.delete` permanently destroys the database instance itself (unless `deletionProtectionEnabled: true` is set, which requires a prior `cloudsql.instances.update` to disable).

### Security Context

Deleting Cloud SQL backup runs in bursts—typically followed by `cloudsql.instances.delete` or destructive SQL table drops—is a high-severity ransomware and recovery-inhibition maneuver (`T1490`, `T1485`). Because Cloud SQL expires old automated backups internally without emitting user-initiated `backupRuns.delete` calls, manual deletion of backups by an IAM user or service account is almost always anomalous and warrants immediate incident response.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudsql.googleapis.com` and `protoPayload.methodName: cloudsql.backupRuns.delete` (monitor alongside `cloudsql.instances.delete` and `cloudsql.instances.update` toggling `backupConfiguration.enabled: false` or `deletionProtectionEnabled: false`). Because `backupRuns.delete` is a Long-Running Operation (LRO), it emits paired start (`operation.first: true`) and completion (`operation.last: true`) audit log entries sharing `operation.id` (`operation.producer: "cloudsql.googleapis.com"`); correlate to `operation.last: true` to confirm deletion succeeded.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Permanent Cloud SQL backup deletion (`cloudsql.backupRuns.delete`; also monitor `cloudsql.instances.delete`). |
| `protoPayload.resourceName` | Targeted Cloud SQL instance losing backup recovery points. |
| `protoPayload.request.id` | Numeric backup run ID permanently deleted. |
| `operation.id`, `operation.first` | LRO correlation ID (`operation.producer: "cloudsql.googleapis.com"`); follow to `operation.last: true` to confirm final deletion outcome. |
| `protoPayload.authenticationInfo.principalEmail` | Principal deleting database backups; verify authorization immediately. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the deletion; correlate with `callerSuppliedUserAgent`. |
| `timestamp` | Timeline marker to spot bulk loop deletions across backup runs and instances. |

### What to Investigate

1. Confirm deletion completed by correlating `operation.id` to `operation.last: true`, and count all `cloudsql.backupRuns.delete` and `cloudsql.instances.delete` events by `principalEmail` across all GCP projects in the organization.
2. Check for preceding data extortion or guardrail weakening: [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/), [cloudsql.instances.update](/events/gcp-cloudsql-instances-update/) (`deletionProtectionEnabled: false`), [BackupDR.DeleteBackup](/events/gcp-backupdr-deletebackup/), [compute.snapshots.delete](/events/gcp-compute-snapshots-delete/), and [storage.buckets.update](/events/gcp-storage-buckets-update/).
3. Verify whether other automated backups (controlled numerically by `backupConfiguration.backupRetentionSettings.retainedBackups`, which are still individually deletable via `backupRuns.delete`), Point-in-Time Recovery (PITR) binary/WAL logs, post-deletion final backups (`finalBackupConfig.enabled` / `retentionDays`), or cross-project immutable Backup and DR vault copies remain intact.
4. Enable `deletionProtectionEnabled: true`, configure `finalBackupConfig` (`enabled: true` with appropriate `retentionDays`) alongside sufficient `backupRetentionSettings.retainedBackups`, and lock cross-project Backup and DR vaults with immutable minimum enforced retention.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` initiates manual deletion (`operation.first: true`) of backup run `1776297600000` on production Cloud SQL instance `prod-billing-pg` via `gcloud sql backups delete`. Completion (`operation.last: true`) is not shown in this start record. Exact `request` field formatting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.sql.backups.delete python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:24:08.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudsql.googleapis.com",
    "methodName": "cloudsql.backupRuns.delete",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/instances/prod-billing-pg",
        "permission": "cloudsql.backupRuns.delete",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/instances/prod-billing-pg",
    "request": {
      "@type": "type.googleapis.com/google.cloud.sql.v1beta4.SqlBackupRunsDeleteRequest",
      "project": "fantasticlogs-prod",
      "instance": "prod-billing-pg",
      "id": "1776297600000"
    },
    "status": {}
  },
  "insertId": "evt030000000008",
  "resource": {
    "type": "cloudsql_database",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "region": "us-central1",
      "database_id": "fantasticlogs-prod:prod-billing-pg"
    }
  },
  "timestamp": "2026-04-16T10:24:08.350000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "90000000-0000-4000-8000-000300000008",
    "producer": "cloudsql.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:24:08.840000Z"
}
```

### Sources

- [Google Cloud SQL Admin API: backupRuns.delete](https://cloud.google.com/sql/docs/postgres/admin-api/rest/v1/backupRuns/delete)
- [Cloud SQL: About Cloud SQL backups](https://cloud.google.com/sql/docs/postgres/backup-recovery/backups)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
