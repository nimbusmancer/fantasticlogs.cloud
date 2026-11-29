---
title: storage.objects.delete
description: "Deletes a Cloud Storage object or specific object generation."
tactics:
  - impact
techniques:
  - T1485
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact storage.objects.delete optional fields await lab capture."
---

### Event

`storage.objects.delete` deletes a live object (or a specific noncurrent `generation` when Object Versioning is enabled) from a Cloud Storage bucket. Whether deletion results in permanent data loss depends on Object Versioning, soft-delete policy retention (7-day default on new buckets), bucket retention locks, and object holds.

### Security Context

Bulk unauthorized object deletions represent cloud data destruction or ransomware impact (`T1485`), and targeted deletion of archived log objects inside a Cloud Logging sink bucket can impair long-term forensic retention. Because Cloud Storage object-level operations are Data Access logs, organizations without GCS `DATA_WRITE` logging enabled often discover wiping only after workloads fail or [storage.buckets.delete](/events/gcp-storage-buckets-delete/) fires.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_WRITE`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.objects.delete`. **Critical blind spot:** Cloud Storage `DATA_WRITE` Data Access logs are **disabled by default** — enable `DATA_WRITE` for `storage.googleapis.com` on sensitive/archive buckets (or at project/folder/org scope, balancing log volume costs) and hold `roles/logging.privateLogViewer` to inspect `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the Cloud Storage object. |
| `protoPayload.resourceName` | Exact bucket and object path (`projects/_/buckets/{bucket}/objects/{object}`). |
| `resource.labels.bucket_name`, `resource.labels.location` | Owning bucket name and region/multi-region location. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `storage.objects.delete` permission and any failure status (such as retention lock or hold denial). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client context (watch for `gcloud.storage.rm` or S3 XML API clients using HMAC keys). |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, deletion time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm the deletion succeeded and look for high-volume deletion bursts from the same `principalEmail` or `callerIp` across buckets or prefixes.
2. Check Object Versioning, soft-delete retention (`gcloud storage ls --soft-deleted`), preceding [storage.buckets.update](/events/gcp-storage-buckets-update/) downgrades, bucket retention policies, and object holds immediately so recoverable objects can be restored before expiration.
3. Correlate preceding [storage.objects.get](/events/gcp-storage-objects-get/) (exfiltration before wipe), [storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/) (S3 XML API access), and subsequent [storage.buckets.delete](/events/gcp-storage-buckets-delete/) events.
4. If the deleted object resided in a log-archive sink bucket, verify whether `_Required` Cloud Logging buckets or independent SIEM copies still hold the archived records.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes `events/iam/2026-04-15/draco-actions.json.gz` from `fantasticlogs-niffler-archive`. Bucket versioning, soft-delete retention status, object generation, and prior reads are not shown, so permanent loss is not established by this record alone. Exact optional field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.storage.rm invocation-id/90000000000000000000010000001000 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T18:01:14.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.objects.delete",
    "authorizationInfo": [
      {
        "resource": "projects/_/buckets/fantasticlogs-niffler-archive/objects/events/iam/2026-04-15/draco-actions.json.gz",
        "permission": "storage.objects.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "storage.googleapis.com",
          "name": "projects/_/buckets/fantasticlogs-niffler-archive/objects/events/iam/2026-04-15/draco-actions.json.gz",
          "type": "storage.googleapis.com/Object"
        }
      }
    ],
    "resourceName": "projects/_/buckets/fantasticlogs-niffler-archive/objects/events/iam/2026-04-15/draco-actions.json.gz",
    "resourceLocation": {
      "currentLocations": [
        "us-central1"
      ]
    }
  },
  "insertId": "evt010000001000",
  "resource": {
    "type": "gcs_bucket",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "bucket_name": "fantasticlogs-niffler-archive",
      "location": "us-central1"
    }
  },
  "timestamp": "2026-04-15T18:01:14.421987Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-15T18:01:14.821987Z"
}
```

### Sources

- [Cloud Storage JSON API: objects.delete](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/delete)
- [Cloud Storage: Object Versioning](https://docs.cloud.google.com/storage/docs/object-versioning)
- [Cloud Storage: Soft Delete Overview](https://docs.cloud.google.com/storage/docs/soft-delete)
- [Configure Data Access Audit Logs](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [Cloud Storage Audit Logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
