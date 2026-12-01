---
title: storage.setIamPermissions
description: "Modifies the IAM allow policy on a Cloud Storage bucket (including public or cross-project grants)."
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact storage.setIamPermissions policyDelta nesting awaits lab capture."
---

### Event

Cloud Storage records bucket IAM policy changes (`buckets.setIamPolicy` in the JSON API or `gcloud storage buckets add-iam-policy-binding`) under `protoPayload.methodName: storage.setIamPermissions` (checking permission `storage.buckets.setIamPolicy`). Binding `roles/storage.objectViewer` or `roles/storage.admin` to `allUsers`, `allAuthenticatedUsers`, or an external service account exposes bucket objects unless blocked by Public Access Prevention (`constraints/storage.publicAccessPrevention`) or VPC Service Controls. Legacy object/bucket ACL modifications emit separate events when Uniform Bucket-Level Access is not enforced.

### Security Context

Granting unauthorized bucket IAM roles to public principals (`allUsers` / `allAuthenticatedUsers`) exposes cloud storage objects for anonymous collection (`T1530`), while granting access to external accounts or service accounts enables cross-project cloud data transfer (`T1537`, directly paralleling AWS `PutBucketPolicy`—for example, granting a Cloud SQL instance service account write access before [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/)). **Critical visibility caveat:** Cloud Audit Logs do **not** log anonymous/unauthenticated reads by `allUsers`, so making a bucket public creates a major exfiltration blind spot unless Cloud Storage usage logs or Cloud Monitoring egress metrics are configured.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.setIamPermissions`. Admin Activity logs are always enabled in `_Required`. Binding changes typically appear under `protoPayload.serviceData.policyDelta.bindingDeltas` (some log pipelines or schema versions map `policyDelta` directly under `protoPayload`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the Cloud Storage bucket's IAM policy. |
| `protoPayload.resourceName`, `resource.labels.bucket_name` | Target bucket path (`projects/_/buckets/{bucket}`) and bucket name. |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Added/removed bindings (`action`, `role`, `member` — high alert for `allUsers`, `allAuthenticatedUsers`, or external principals). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `storage.buckets.setIamPolicy` permission and any failure status (such as Public Access Prevention denial). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `resource.labels.location`, `timestamp`, `logName` | Project ID, bucket location, event time, and Admin Activity stream. |

### What to Investigate

1. Confirm the policy update succeeded (`protoPayload.status` empty/OK) and inspect `bindingDeltas` for `allUsers`, `allAuthenticatedUsers`, personal `@gmail.com` accounts, or external service accounts.
2. Verify whether Public Access Prevention (`enforced` vs. `inherited`) and Uniform Bucket-Level Access are enabled on the bucket and organization (`constraints/storage.publicAccessPrevention`).
3. If `allUsers` was briefly granted, check GCS usage logs (if configured) and Cloud Monitoring `storage.googleapis.com/network/sent_bytes_count` spikes — standard Cloud Audit Logs will **not** show unauthenticated downloads.
4. Correlate nearby [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), [storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/), [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/), and [bigquery.jobs.insert](/events/gcp-bigquery-jobs-insert/) events.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` adds `roles/storage.objectViewer` for `allUsers` on `fantasticlogs-demiguise-models`. Effective Public Access Prevention state and any anonymous downloads are not shown in this record alone. Exact `serviceData.policyDelta` vs. `policyDelta` nesting and optional `request`/`response` disclosure remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.storage.buckets.add-iam-policy-binding invocation-id/90000000000000000000010000001001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:25:47.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.setIamPermissions",
    "authorizationInfo": [
      {
        "resource": "projects/_/buckets/fantasticlogs-demiguise-models",
        "permission": "storage.buckets.setIamPolicy",
        "granted": true,
        "resourceAttributes": {
          "service": "storage.googleapis.com",
          "name": "projects/_/buckets/fantasticlogs-demiguise-models",
          "type": "storage.googleapis.com/Bucket"
        }
      }
    ],
    "resourceName": "projects/_/buckets/fantasticlogs-demiguise-models",
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "bindingDeltas": [
          {
            "action": "ADD",
            "role": "roles/storage.objectViewer",
            "member": "allUsers"
          }
        ]
      }
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1"
      ]
    }
  },
  "insertId": "evt010000001001",
  "resource": {
    "type": "gcs_bucket",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "bucket_name": "fantasticlogs-demiguise-models",
      "location": "us-central1"
    }
  },
  "timestamp": "2026-04-15T17:25:47.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T17:25:47.821987Z"
}
```

### Sources

- [Cloud Storage JSON API: buckets.setIamPolicy](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/setIamPolicy)
- [Cloud Storage: Public Access Prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention)
- [Cloud Storage Audit Logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
