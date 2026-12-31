---
title: storage.buckets.delete
description: "Deletes an empty Cloud Storage bucket, subject to soft-delete retention policy."
tactics:
  - impact
techniques:
  - T1485
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Storage Soft Delete & buckets.delete docs; MITRE ATT&CK v19.1). Sample is synthetic; exact storage.buckets.delete optional fields await lab capture."
---

### Event

`storage.buckets.delete` deletes a Cloud Storage bucket once it contains no live or noncurrent objects (soft-deleted objects and incomplete multipart uploads do not block bucket deletion; the JSON API has no `force=true` flag — CLI tools like `gcloud storage rm -r` delete objects first). If the bucket had a soft-delete policy enabled (7-day default on new buckets), the deleted bucket and its soft-deleted objects may remain recoverable until the retention duration expires.

### Security Context

Unauthorized bucket deletion disrupts application storage, log archives, Terraform state, or ML pipelines (`T1485`), and often follows bulk [storage.objects.delete](/events/gcp-storage-objects-delete/) calls during ransomware or wiper impact. Verify soft-delete policy status immediately — a deleted bucket with active soft-delete retention can be restored before permanent purge. Routine environment teardown invokes the same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.buckets.delete`. Admin Activity logs are always enabled in `_Required`. Because GCS bucket deletion logs are relatively minimal by default, inspect `resource.labels.bucket_name`, `protoPayload.resourceName`, and `protoPayload.status` for failures.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the Cloud Storage bucket. |
| `protoPayload.resourceName`, `resource.labels.bucket_name` | Deleted bucket path (`projects/_/buckets/{bucket}`) and bucket name. |
| `resource.labels.location`, `protoPayload.resourceLocation.currentLocations` | Bucket region/multi-region location. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `storage.buckets.delete` permission and any failure status (such as non-empty bucket or retention lock). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Owning project, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the deletion succeeded (`protoPayload.status` empty/OK) and compare actor, bucket, and timing against approved decommissioning or Terraform runs.
2. Check immediately whether the bucket is recoverable via Cloud Storage soft-delete (`gcloud storage ls --buckets --soft-deleted --full`, which returns soft-deleted buckets and the generation numbers required for restoration) before the retention window lapses.
3. Search Data Access logs **before** `timestamp` for bulk [storage.objects.delete](/events/gcp-storage-objects-delete/) or [storage.objects.get](/events/gcp-storage-objects-get/) (exfiltration-then-wipe) calls by the same principal or IP, and inspect prior [storage.setIamPermissions](/events/gcp-storage-setiampermissions/) changes.
4. Check whether the bucket was a Cloud Logging sink destination ([logging.sinks.delete](/events/gcp-logging-sinks-delete/)), backup repository, or Terraform state backend, and assess downstream impact.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes `fantasticlogs-occamy-ingest` in `us-central1`. Prior object deletions, soft-delete retention policy, and application outage impact are not shown in this record alone. Exact optional field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.storage.buckets.delete invocation-id/90000000000000000000010000000110 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T18:09:18.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.buckets.delete",
    "authorizationInfo": [
      {
        "resource": "projects/_/buckets/fantasticlogs-occamy-ingest",
        "permission": "storage.buckets.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "storage.googleapis.com",
          "name": "projects/_/buckets/fantasticlogs-occamy-ingest",
          "type": "storage.googleapis.com/Bucket"
        }
      }
    ],
    "resourceName": "projects/_/buckets/fantasticlogs-occamy-ingest",
    "resourceLocation": {
      "currentLocations": [
        "us-central1"
      ]
    }
  },
  "insertId": "evt010000000110",
  "resource": {
    "type": "gcs_bucket",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "bucket_name": "fantasticlogs-occamy-ingest",
      "location": "us-central1"
    }
  },
  "timestamp": "2026-04-15T18:09:18.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T18:09:18.821987Z"
}
```

### Sources

- [Cloud Storage JSON API: buckets.delete](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/delete)
- [Cloud Storage: Soft Delete Overview](https://docs.cloud.google.com/storage/docs/soft-delete)
- [Cloud Storage: Buckets Overview](https://docs.cloud.google.com/storage/docs/buckets)
- [Cloud Storage Audit Logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
