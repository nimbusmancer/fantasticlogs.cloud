---
title: KeyManagementService.DestroyCryptoKeyVersion
description: "Schedules a Cloud KMS cryptographic key version for permanent destruction (crypto-shredding)."
tactics:
  - impact
techniques:
  - T1485
  - T1490
csp: GCP
service: GCP - Cloud KMS
tags: ["GCP", "Cloud KMS"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud KMS Audit Logging & destroy-restore docs; MITRE ATT&CK v19.1). Sample is synthetic; exact DestroyCryptoKeyVersion response fields await lab capture."
---

### Event

`DestroyCryptoKeyVersion` (RPC `google.cloud.kms.v1.KeyManagementService.DestroyCryptoKeyVersion`, emitted in Cloud Audit Logs under the unqualified short `methodName: "DestroyCryptoKeyVersion"`) transitions a Cloud KMS key version into `DESTROY_SCHEDULED` state, immediately disabling cryptographic operations (encryption and decryption) and scheduling irreversible key-material erasure after the key's `destroyScheduledDuration` (default 30 days, configurable down to 24 hours; minimum enforced via `constraints/cloudkms.minimumDestroyScheduledDuration`). Before `destroyTime` arrives, an authorized administrator can cancel destruction via `RestoreCryptoKeyVersion` (which returns the version to `DISABLED`, requiring an additional `enable` step to resume encryption/decryption).

### Security Context

Destroying Customer-Managed Encryption Keys (CMEK) protecting Cloud Storage buckets, BigQuery datasets, Cloud SQL instances, persistent disks, or Secret Manager secrets renders both live data and encrypted backups immediately unreadable — and permanently unrecoverable once `destroyTime` elapses (`T1485`, `T1490`, GCP direct parity with AWS `kms:ScheduleKeyDeletion`). Even a short `24h` destruction window leaves little time for detection, making every unauthorized `DestroyCryptoKeyVersion` call a critical emergency alert.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudkms.googleapis.com`, `protoPayload.methodName: DestroyCryptoKeyVersion` (unqualified short name — do **not** filter on `google.cloud.kms.v1.KeyManagementService.DestroyCryptoKeyVersion`), and `resource.type: cloudkms_cryptokeyversion`. Admin Activity logs are always enabled in `_Required`. Inspect `protoPayload.response.destroyTime` immediately to know your exact recovery deadline.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Unqualified short KMS audit method name (`DestroyCryptoKeyVersion`, paired with `serviceName: cloudkms.googleapis.com`). |
| `protoPayload.authenticationInfo.principalEmail` | Identity scheduling cryptographic key version destruction. |
| `protoPayload.resourceName`, `protoPayload.request.name` | Target key ring, crypto key, and version (`.../cryptoKeys/{key}/cryptoKeyVersions/{ver}`). |
| `protoPayload.response.state`, `protoPayload.response.destroyTime` | Confirms `DESTROY_SCHEDULED` state and the exact irreversible erasure deadline (restore before this time!). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `cloudkms.cryptoKeyVersions.destroy` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context (`gcloud.kms.keys.versions.destroy`). |
| `resource.type`, `resource.labels.*`, `timestamp`, `logName`, `insertId` | Dedicated `cloudkms_cryptokeyversion` resource (`project_id`, `location`, `key_ring_id`, `crypto_key_id`, `crypto_key_version_id`), event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. **Act immediately on `response.destroyTime`:** verify whether destruction was approved; if unauthorized, run `gcloud kms keys versions restore` (`RestoreCryptoKeyVersion`) before the countdown expires **and then re-enable the key version** (`gcloud kms keys versions enable`, because restoring transitions the version to `DISABLED` rather than `ENABLED`, leaving CMEK encryption/decryption broken until re-enabled), and revoke the caller's `cloudkms.cryptoKeyVersions.destroy` access.
2. Inventory every GCP resource protected by this CMEK key (via Cloud KMS Key Usage Tracking / Cloud Asset Inventory) — GCS buckets, BigQuery tables, Cloud SQL instances, GCE disks, and Secret Manager secrets will fail decryption while `DESTROY_SCHEDULED`.
3. Check for prior KMS permission tampering ([KeyManagementService.SetIamPolicy](/events/gcp-cloudkms-setiampolicy/)), data exfiltration ([storage.objects.get](/events/gcp-storage-objects-get/), [bigquery.jobs.insert](/events/gcp-bigquery-jobs-insert/), [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/)), and parallel destructive calls ([BackupDR.DeleteBackup](/events/gcp-backupdr-deletebackup/), [compute.snapshots.delete](/events/gcp-compute-snapshots-delete/), [storage.buckets.delete](/events/gcp-storage-buckets-delete/), [secretmanager.secrets.delete](/events/gcp-secretmanager-secrets-delete/)).
4. Verify whether `constraints/cloudkms.minimumDestroyScheduledDuration` should be enforced org-wide to prevent 24-hour crypto-shredding windows.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` schedules destruction of primary key version `1` of `prod-cmek-data-key` (`state: DESTROY_SCHEDULED`, 24-hour countdown to `2026-04-17T11:14:08Z`). Protected downstream resources and any restoration attempt are not shown in this record alone. Exact optional response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.kms.keys.versions.destroy invocation-id/90000000000000000000020000000028 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T11:14:08.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudkms.googleapis.com",
    "methodName": "DestroyCryptoKeyVersion",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/keyRings/prod-keyring/cryptoKeys/prod-cmek-data-key/cryptoKeyVersions/1",
        "permission": "cloudkms.cryptoKeyVersions.destroy",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/keyRings/prod-keyring/cryptoKeys/prod-cmek-data-key/cryptoKeyVersions/1",
    "request": {
      "@type": "type.googleapis.com/google.cloud.kms.v1.DestroyCryptoKeyVersionRequest",
      "name": "projects/fantasticlogs-prod/locations/us-central1/keyRings/prod-keyring/cryptoKeys/prod-cmek-data-key/cryptoKeyVersions/1"
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.kms.v1.CryptoKeyVersion",
      "name": "projects/fantasticlogs-prod/locations/us-central1/keyRings/prod-keyring/cryptoKeys/prod-cmek-data-key/cryptoKeyVersions/1",
      "state": "DESTROY_SCHEDULED",
      "destroyTime": "2026-04-17T11:14:08.250000Z",
      "protectionLevel": "SOFTWARE"
    }
  },
  "insertId": "evt020000000028",
  "resource": {
    "type": "cloudkms_cryptokeyversion",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "location": "us-central1",
      "key_ring_id": "prod-keyring",
      "crypto_key_id": "prod-cmek-data-key",
      "crypto_key_version_id": "1"
    }
  },
  "timestamp": "2026-04-16T11:14:08.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T11:14:08.610000Z"
}
```

### Sources

- [Cloud KMS API: cryptoKeyVersions.destroy](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/destroy)
- [Cloud KMS: Destroying and Restoring Key Versions](https://docs.cloud.google.com/kms/docs/destroy-restore)
- [Cloud KMS Audit Logging](https://docs.cloud.google.com/kms/docs/audit-logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
