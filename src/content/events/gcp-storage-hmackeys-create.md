---
title: storage.hmacKeys.create
description: "Creates a long-lived S3-compatible HMAC access key for a service account's Cloud Storage XML API access."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact storage.hmacKeys.create request/response disclosure awaits lab capture."
---

### Event

`storage.hmacKeys.create` generates a long-lived 61-character `GOOG*` access ID and secret pair for authenticating Cloud Storage XML API (S3-interoperability) requests as a target service account (user-scoped HMAC keys use 24-character access IDs). HMAC keys are completely separate from IAM RSA service-account keys — they cannot mint Google OAuth tokens for non-storage APIs, **and they are NOT blocked by `constraints/iam.disableServiceAccountKeyCreation`**.

### Security Context

Creating an HMAC key for a service account with broad Cloud Storage access is a favorite stealthy GCP persistence and privilege-escalation technique (`T1098.001`) because it evades IAM key-creation org policies and teams monitoring only [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/). Rotating or deleting IAM RSA keys does not revoke HMAC keys, so compromised HMAC credentials can quietly exfiltrate or destroy GCS buckets until explicitly deactivated and deleted via the HMAC inventory.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: storage.googleapis.com` and `protoPayload.methodName: storage.hmacKeys.create`. Admin Activity logs are always enabled in `_Required`. The HMAC `secret` is returned once to the caller and never logged; verify exact `request`/`response.metadata` disclosure in your environment against a captured log.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity creating the Cloud Storage HMAC key. |
| `protoPayload.request.serviceAccountEmail`, `protoPayload.response.metadata.serviceAccountEmail` | Target service account whose Cloud Storage IAM permissions the HMAC key inherits. |
| `protoPayload.response.metadata.accessId`, `protoPayload.resourceName` | 61-character `GOOG*` HMAC access ID for tracking state changes and XML API access. |
| `protoPayload.response.metadata.state` | Initial key state (`ACTIVE`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `storage.hmacKeys.create` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, creation time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify whether the caller and target service account have an approved S3-interoperability use case; unexpected `storage.hmacKeys.create` events in modern GCP estates are high-priority alerts.
2. Audit every Cloud Storage bucket the target service account (`serviceAccountEmail`) can read, write, or delete across all projects.
3. Search Cloud Storage Data Access logs (if enabled) for XML API [storage.objects.get](/events/gcp-storage-objects-get/), `storage.objects.list`, or [storage.objects.delete](/events/gcp-storage-objects-delete/) activity attributed to `serviceAccountEmail`, especially from external IPs.
4. During containment, deactivate (`state: INACTIVE`) and delete the HMAC key via `gcloud storage hmac update` / `delete` — deleting IAM keys on the service account leaves HMAC keys active.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates an `ACTIVE` 61-character service-account HMAC key (`GOOG0000000000000000000000000000000000000000000000000SAMPLE01`) for `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com`. The HMAC `secret` is omitted, and no subsequent XML API object reads are shown. Exact response metadata inclusion in Cloud Audit Logs remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.storage.hmac.create invocation-id/90000000000000000000010000000111 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T13:58:55.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "storage.googleapis.com",
    "methodName": "storage.hmacKeys.create",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/hmacKeys",
        "permission": "storage.hmacKeys.create",
        "granted": true,
        "resourceAttributes": {
          "service": "storage.googleapis.com",
          "name": "projects/fantasticlogs-prod/hmacKeys",
          "type": "storage.googleapis.com/HmacKey"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/hmacKeys/GOOG0000000000000000000000000000000000000000000000000SAMPLE01",
    "request": {
      "@type": "type.googleapis.com/storage.hmacKeys.create",
      "projectId": "fantasticlogs-prod",
      "serviceAccountEmail": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com"
    },
    "response": {
      "@type": "type.googleapis.com/storage.hmacKey",
      "metadata": {
        "accessId": "GOOG0000000000000000000000000000000000000000000000000SAMPLE01",
        "id": "fantasticlogs-prod/GOOG0000000000000000000000000000000000000000000000000SAMPLE01",
        "projectId": "fantasticlogs-prod",
        "serviceAccountEmail": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
        "state": "ACTIVE",
        "timeCreated": "2026-04-15T13:58:55.321987Z",
        "updated": "2026-04-15T13:58:55.321987Z",
        "etag": "BwSAMPLEetag10111="
      }
    }
  },
  "insertId": "evt010000000111",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "storage.googleapis.com",
      "method": "storage.hmacKeys.create"
    }
  },
  "timestamp": "2026-04-15T13:58:55.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T13:58:55.821987Z"
}
```

### Sources

- [Cloud Storage: HMAC Keys Overview](https://docs.cloud.google.com/storage/docs/authentication/hmackeys)
- [Cloud Storage JSON API: projects.hmacKeys.create](https://docs.cloud.google.com/storage/docs/json_api/v1/projects/hmacKeys/create)
- [Cloud Storage Audit Logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
