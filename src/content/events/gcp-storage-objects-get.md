---
title: storage.objects.get
description: "Downloads or reads an object from a Google Cloud Storage bucket."
tactics:
  - collection
techniques:
  - T1530
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact storage.objects.get DATA_READ optional fields await lab capture."
---

### Event

`storage.objects.get` records an authenticated read or download of a Cloud Storage object (requiring `storage.objects.get`). It covers JSON API, XML API (including HMAC-key authenticated S3-compatible clients), and `gcloud storage cp` / `gsutil` downloads, but does **not** record unauthenticated public downloads by `allUsers`.

### Security Context

Anomalous `storage.objects.get` bursts — especially from human accounts, newly impersonated service accounts ([generateAccessToken](/events/gcp-generateaccesstoken/)), newly created HMAC keys ([storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/)), or external IPs reading backup, Terraform state, PII, or log-archive buckets — are the primary Cloud Storage data-collection signal (`T1530`, GCP parity with AWS `s3:GetObject`). High-volume applications read GCS continuously, so pair `DATA_READ` logging selectively with sensitive buckets and focus detections on caller/IP anomalies and mass-download spikes.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.objects.get`. **Critical blind spot:** Cloud Storage `DATA_READ` Data Access logs are **disabled by default** (and can be costly on high-QPS buckets) — enable `DATA_READ` selectively on high-sensitivity projects/buckets and hold `roles/logging.privateLogViewer` to inspect `_Default`. Anonymous `allUsers` downloads are never logged here; use GCS usage logs or Cloud Monitoring egress metrics for public buckets.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Authenticated identity downloading the object (inspect `serviceAccountDelegationInfo` if impersonated). |
| `protoPayload.resourceName` | Exact bucket and object path (`projects/_/buckets/{bucket}/objects/{object}`). |
| `resource.labels.bucket_name`, `resource.labels.location` | Bucket name and storage region/multi-region. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `storage.objects.get` permission and any failure/denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP (watch for non-GCP external IPs) and client string (`gcloud.storage.cp`, `rclone`, `aws-cli` via HMAC). |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, read time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Aggregate `storage.objects.get` volume by `principalEmail` and `callerIp` to quantify total objects downloaded and determine whether sensitive prefixes (`backups/`, `terraform.tfstate`, `exports/`) were targeted.
2. Check preceding discovery ([storage.buckets.list](/events/gcp-storage-buckets-list/)), credential creation ([storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/), [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/)), or impersonation ([generateAccessToken](/events/gcp-generateaccesstoken/)).
3. Look for follow-on destructive wiping ([storage.objects.delete](/events/gcp-storage-objects-delete/), [storage.buckets.delete](/events/gcp-storage-buckets-delete/)) indicating exfiltration-then-ransomware.
4. Check Cloud Monitoring `sent_bytes_count` and VPC Service Controls dry-run/enforced logs to measure total egress volume.

### Sample Event

**Synthetic scenario.** `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com` (delegated from `draco@fantasticlogs.cloud`) downloads `state/prod-infra.tfstate` from `fantasticlogs-niffler-archive` from external IP `203.0.113.66`. Object size and transferred byte count are not guaranteed in standard audit entries and should be corroborated via Cloud Monitoring or bucket metadata. Exact optional field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "principalSubject": "serviceAccount:occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "serviceAccountDelegationInfo": [
        {
          "firstPartyPrincipal": {
            "principalEmail": "draco@fantasticlogs.cloud"
          }
        }
      ]
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.storage.cp invocation-id/90000000000000000000020000000019 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T09:51:38.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.objects.get",
    "authorizationInfo": [
      {
        "resource": "projects/_/buckets/fantasticlogs-niffler-archive/objects/state/prod-infra.tfstate",
        "permission": "storage.objects.get",
        "granted": true,
        "resourceAttributes": {
          "service": "storage.googleapis.com",
          "name": "projects/_/buckets/fantasticlogs-niffler-archive/objects/state/prod-infra.tfstate",
          "type": "storage.googleapis.com/Object"
        }
      }
    ],
    "resourceName": "projects/_/buckets/fantasticlogs-niffler-archive/objects/state/prod-infra.tfstate",
    "resourceLocation": {
      "currentLocations": [
        "us-central1"
      ]
    }
  },
  "insertId": "evt020000000019",
  "resource": {
    "type": "gcs_bucket",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "bucket_name": "fantasticlogs-niffler-archive",
      "location": "us-central1"
    }
  },
  "timestamp": "2026-04-16T09:51:38.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T09:51:38.610000Z"
}
```

### Sources

- [Cloud Storage JSON API: objects.get](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/get)
- [Cloud Storage Audit Logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [Configure Data Access Audit Logs](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
