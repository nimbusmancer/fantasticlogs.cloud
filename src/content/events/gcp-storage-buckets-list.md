---
title: storage.buckets.list
description: "Enumerates all Cloud Storage buckets owned by a GCP project."
tactics:
  - discovery
techniques:
  - T1580
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact storage.buckets.list ADMIN_READ audit fields await lab capture."
---

### Event

`storage.buckets.list` lists all Cloud Storage buckets inside a target GCP project (requiring `storage.buckets.list`). Listing buckets reveals bucket names, locations, storage classes, and metadata without reading any bucket objects.

### Security Context

Enumerating Cloud Storage buckets is a standard cloud infrastructure discovery step (`T1580`, GCP parity with AWS `s3:ListBuckets`) preceding object enumeration (`storage.objects.list`), data exfiltration ([storage.objects.get](/events/gcp-storage-objects-get/)), public exposure ([storage.setIamPermissions](/events/gcp-storage-setiampermissions/)), or destructive wiping ([storage.objects.delete](/events/gcp-storage-objects-delete/), [storage.buckets.delete](/events/gcp-storage-buckets-delete/)). Console browsing and CI/CD tools call this API routinely, so focus on unexpected service accounts, external IPs, and rapid multi-service enumeration sequences.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.buckets.list`. **Critical blind spot:** Cloud Storage `ADMIN_READ` Data Access logs are **disabled by default** — enable `ADMIN_READ` for `storage.googleapis.com` and hold `roles/logging.privateLogViewer` to inspect `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity enumerating project Cloud Storage buckets. |
| `protoPayload.resourceName`, `resource.labels.project_id` | Target project whose buckets were listed. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `storage.buckets.list` permission and any failure/denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client string (`gcloud.storage.ls`, `gsutil`, Python/Go scripts, or S3 XML API clients via HMAC keys). |
| `timestamp`, `logName`, `insertId` | Discovery time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Verify whether `principalEmail` is expected to inventory buckets — single-bucket application service accounts rarely need project-wide `storage.buckets.list`.
2. Search immediately after `timestamp` for `storage.objects.list`, [storage.objects.get](/events/gcp-storage-objects-get/), [storage.setIamPermissions](/events/gcp-storage-setiampermissions/), [storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/), or [storage.objects.delete](/events/gcp-storage-objects-delete/).
3. Correlate concurrent discovery calls from the same caller or IP: [google.iam.admin.v1.ListServiceAccounts](/events/gcp-iam-listserviceaccounts/), [SecretManagerService.ListSecrets](/events/gcp-secretmanagerservice-listsecrets/), and [compute.instances.list](/events/gcp-compute-instances-list/).
4. Check `callerSuppliedUserAgent` for S3-interoperability tooling (`aws-cli`, `s3cmd`, `rclone`) indicating use of an HMAC key.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` lists all buckets in `fantasticlogs-prod` via `gcloud storage ls`. Bucket names and subsequent object downloads are not shown in this discovery record. Exact optional field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.storage.ls invocation-id/90000000000000000000020000000004 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:11:05.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.buckets.list",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "storage.buckets.list",
        "granted": true,
        "resourceAttributes": {
          "service": "storage.googleapis.com",
          "name": "projects/fantasticlogs-prod",
          "type": "storage.googleapis.com/Bucket"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod"
  },
  "insertId": "evt020000000004",
  "resource": {
    "type": "gcs_bucket",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "bucket_name": "",
      "location": ""
    }
  },
  "timestamp": "2026-04-16T08:11:05.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:11:05.610000Z"
}
```

### Sources

- [Cloud Storage JSON API: buckets.list](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/list)
- [Cloud Storage Audit Logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [MITRE ATT&CK T1580](https://attack.mitre.org/techniques/T1580/)
