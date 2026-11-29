---
title: google.logging.v2.LoggingServiceV2.DeleteLog
description: "Deletes a named log stream's entries from the global _Default Cloud Logging bucket."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact DeleteLog audit fields await lab capture."
---

### Event

`google.logging.v2.LoggingServiceV2.DeleteLog` deletes all stored log entries matching a specific `logName` inside the global `_Default` log bucket (for example, `cloudaudit.googleapis.com%2Fdata_access`). New entries arriving afterward recreate the log stream, and entries written immediately before or after deletion have documented timing caveats. `DeleteLog` cannot erase Admin Activity, System Event, or Access Transparency records protected in `_Required`, nor entries already routed to custom buckets, BigQuery, Cloud Storage, or external SIEM sinks.

### Security Context

Deleting `data_access` or application logs in `_Default` is a classic cloud anti-forensics action intended to remove evidence of secret reads, BigQuery queries, or impersonation (`T1685.002`). However, the `DeleteLog` call itself is always recorded in the immutable `_Required` Admin Activity stream, turning attempted log wiping into a high-fidelity intrusion alarm.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: logging.googleapis.com` and `protoPayload.methodName: google.logging.v2.LoggingServiceV2.DeleteLog`. Admin Activity logs are always enabled in `_Required` and cannot be deleted via `DeleteLog`. Inspect `protoPayload.request.logName` (URL-encoded) to identify which log stream was targeted.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the Cloud Logging stream. |
| `protoPayload.request.logName`, `protoPayload.resourceName` | URL-encoded target log stream (high alert for `%2Fdata_access` or security/application logs). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `logging.logs.delete` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify whether the caller was authorized to delete logs — deleting `cloudaudit.googleapis.com%2Fdata_access` in production is almost never legitimate.
2. Pivot immediately to surviving log copies stored in custom log buckets, organization/folder aggregated sinks, BigQuery/GCS exports, or your external SIEM to recover the entries erased from `_Default`.
3. Investigate everything the caller did in `_Required` Admin Activity logs **before** `timestamp` (for example, [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), or [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/)).
4. Check for parallel logging-impairment actions: [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), [google.logging.v2.ConfigServiceV2.UpdateExclusion](/events/gcp-google-logging-v2-configservicev2-updateexclusion/), [logging.sinks.update](/events/gcp-logging-sinks-update/), and [logging.sinks.delete](/events/gcp-logging-sinks-delete/).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes `projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access` from the global `_Default` bucket. Prior Data Access events and external sink copies are not shown, so complete evidence destruction is not established by this record alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.logging.logs.delete invocation-id/90000000000000000000000000000100 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:48:02.778899100Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "logging.googleapis.com",
    "methodName": "google.logging.v2.LoggingServiceV2.DeleteLog",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
        "permission": "logging.logs.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "logging.googleapis.com",
          "name": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
          "type": "logging.googleapis.com/Log"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
    "request": {
      "@type": "type.googleapis.com/google.logging.v2.DeleteLogRequest",
      "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt0000000100",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "logging.googleapis.com",
      "method": "google.logging.v2.LoggingServiceV2.DeleteLog"
    }
  },
  "timestamp": "2026-04-15T15:48:02.978899Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:48:03.378899Z"
}
```

### Sources

- [Cloud Logging API: projects.logs.delete](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.logs/delete)
- [Cloud Logging: Log Buckets and Storage](https://docs.cloud.google.com/logging/docs/store-log-entries)
- [Cloud Logging Audit Logging](https://docs.cloud.google.com/logging/docs/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
