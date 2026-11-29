---
title: storage.buckets.update
description: "Updates Google Cloud Storage bucket security and recovery settings, including disabling soft-delete, object versioning, uniform bucket-level access, or unlocked retention policies."
tactics:
  - impact
  - defense-impairment
techniques:
  - T1490
  - T1685
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage", "Ransomware"]
reviewNote: "Full audit reviewed: November 29, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; Cloud Storage storage.buckets.update softDeletePolicy/versioning request serialization awaits lab capture."
---

### Event

Modifies configuration on a Google Cloud Storage bucket (`storage.buckets.update` or `storage.buckets.patch`). Critical security and anti-ransomware properties controlled here include `softDeletePolicy.retentionDurationSeconds` (setting to `0` disables the default 7-day soft-delete recycle window!), `versioning.enabled` (disabling object versioning), `retentionPolicy` (removing/shortening unlocked bucket retention policies), `lifecycle.rule` (adding a 0-day auto-delete rule), `iamConfiguration.publicAccessPrevention` (`enforced` -> `inherited`), and `logging` (disabling GCS access log delivery).

### Security Context

Disabling GCS `softDeletePolicy` (`retentionDurationSeconds: 0`) and `versioning.enabled: false` (or injecting an aggressive 1-day `Delete` lifecycle rule) is the GCP ransomware precursor directly preceding `storage.objects.delete` (`T1490`, `T1685`)—completing 3-cloud storage anti-recovery parity alongside AWS S3 Object Lock bypass / lifecycle abuse and Azure Backup soft-delete disablement! Note that locked bucket retention policies (`retentionPolicy.isLocked: true`) cannot be removed or shortened via `storage.buckets.update`. Because production bucket protection settings are configured via Terraform and rarely downgraded, alert on `retentionDurationSeconds: 0`, `versioning.enabled: false`, `publicAccessPrevention: inherited`, or unexpected lifecycle `Delete` rules.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.buckets.update` (also monitor `storage.buckets.patch`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Modifies GCS bucket protection, lifecycle, and access settings (`storage.buckets.update`). |
| `protoPayload.resourceName` | Targeted Cloud Storage bucket (`projects/_/buckets/<bucket-name>`). |
| `protoPayload.request.softDeletePolicy` | `retentionDurationSeconds: "0"` disables soft-delete recovery on newly deleted objects! |
| `protoPayload.request.versioning` | `enabled: false` disables object version retention prior to destructive overwrites/deletes. |
| `protoPayload.authenticationInfo.principalEmail` | Principal weakening bucket resilience; distinguish IaC pipelines from interactive users. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the change; correlate with `callerSuppliedUserAgent`. |

### What to Investigate

1. Diff the modified bucket settings (`softDeletePolicy`, `versioning`, `retentionPolicy`, `lifecycle`, `iamConfiguration.publicAccessPrevention`, `encryption`) against Terraform state.
2. Check immediately for follow-on destructive or exfiltration actions on the same bucket: [storage.objects.delete](/events/gcp-storage-objects-delete/), [storage.buckets.delete](/events/gcp-storage-buckets-delete/), [storage.objects.get](/events/gcp-storage-objects-get/), and [storage.setIamPermissions](/events/gcp-storage-setiampermissions/).
3. Correlate parallel anti-recovery activity across the project: [BackupDR.DeleteBackup](/events/gcp-backupdr-deletebackup/), [cloudsql.backupRuns.delete](/events/gcp-cloudsql-backupruns-delete/), [compute.snapshots.delete](/events/gcp-compute-snapshots-delete/), and [DestroyCryptoKeyVersion](/events/gcp-cloudkms-destroycryptokeyversion/).
4. Re-enable `softDeletePolicy` and `versioning`, enable **Bucket Lock** on immutable archive buckets, and enforce `constraints/storage.publicAccessPrevention` via Org Policy.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates bucket `fantasticlogs-prod-backups` to disable `softDeletePolicy` (`retentionDurationSeconds: "0"`) and turn off `versioning` (`enabled: false`) right before wiping objects. Exact `request` field serialization remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.storage.buckets.update python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:58:14.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.buckets.update",
    "authorizationInfo": [
      {
        "resource": "projects/_/buckets/fantasticlogs-prod-backups",
        "permission": "storage.buckets.update",
        "granted": true
      }
    ],
    "resourceName": "projects/_/buckets/fantasticlogs-prod-backups",
    "request": {
      "@type": "type.googleapis.com/google.storage.v1.UpdateBucketRequest",
      "softDeletePolicy": {
        "retentionDurationSeconds": "0"
      },
      "versioning": {
        "enabled": false
      }
    },
    "status": {}
  },
  "insertId": "evt030000000019",
  "resource": {
    "type": "gcs_bucket",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "bucket_name": "fantasticlogs-prod-backups",
      "location": "us-central1"
    }
  },
  "timestamp": "2026-04-16T10:58:14.340000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:58:14.890000Z"
}
```

### Sources

- [Google Cloud Storage JSON API: buckets.update](https://cloud.google.com/storage/docs/json_api/v1/buckets/update)
- [Google Cloud Storage: Soft delete](https://cloud.google.com/storage/docs/soft-delete)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
