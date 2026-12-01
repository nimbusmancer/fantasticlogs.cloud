---
title: google.logging.v2.ConfigServiceV2.DeleteSink
description: "Deletes a Cloud Logging sink, halting future log routing to its destination."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact DeleteSink audit fields await lab capture."
---

### Event

`google.logging.v2.ConfigServiceV2.DeleteSink` permanently deletes a user-defined project, folder, organization, or billing-account Cloud Logging sink configuration, immediately stopping future log export to its destination (Pub/Sub SIEM forwarder, BigQuery dataset, Cloud Storage archive, or custom log bucket). Built-in `_Required` and `_Default` sinks cannot be deleted via `DeleteSink` (disabling `_Default` instead emits `UpdateSink` with `disabled: true`). Logs already delivered to the destination are not deleted, and `_Required` Admin Activity logs remain intact in Cloud Logging.

### Security Context

Deleting a SIEM export sink or central archive sink blinds downstream security alerting and long-term forensic retention (`T1685.002`, GCP equivalent of AWS `cloudtrail:DeleteTrail`). Impact depends on whether independent organization-level aggregated sinks (`includeChildren: true`) still route logs out of the compromised project; attackers with only project-level permissions cannot delete parent folder or organization sinks.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: logging.googleapis.com` and `protoPayload.methodName: google.logging.v2.ConfigServiceV2.DeleteSink`. Admin Activity logs are always enabled in `_Required`. Note that `DeleteSinkRequest` records only `sinkName` — recover the former `destination` and `filter` from IaC, Cloud Asset Inventory, or prior `CreateSink` / [logging.sinks.update](/events/gcp-logging-sinks-update/) logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the Cloud Logging sink. |
| `protoPayload.request.sinkName`, `protoPayload.resourceName` | Deleted sink resource path (`projects|folders|organizations/{id}/sinks/{sink}`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `logging.sinks.delete` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Owning resource, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify actor, deleted sink, and timing against approved observability/IaC decommissioning.
2. Recover the deleted sink's prior `destination` (Pub/Sub, BigQuery, GCS, or log bucket), `filter`, and `exclusions` to identify which SIEM pipelines or compliance archives lost visibility.
3. Check for companion logging tampering from the same caller: [logging.sinks.update](/events/gcp-logging-sinks-update/), [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), [google.logging.v2.ConfigServiceV2.UpdateExclusion](/events/gcp-google-logging-v2-configservicev2-updateexclusion/), and [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/).
4. Pivot into `_Required` Admin Activity logs and any organization-level aggregated sinks for activity occurring **after** `timestamp` that failed to reach the deleted sink's destination.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes project sink `niffler-archive-bigquery-export`. Because `DeleteSinkRequest` does not carry the deleted sink's prior configuration, its former destination and whether an org-level sink remained active must be corroborated externally. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.logging.sinks.delete invocation-id/90000000000000000000001111111111 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:58:14.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "logging.googleapis.com",
    "methodName": "google.logging.v2.ConfigServiceV2.DeleteSink",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/sinks/niffler-archive-bigquery-export",
        "permission": "logging.sinks.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "logging.googleapis.com",
          "name": "projects/fantasticlogs-prod/sinks/niffler-archive-bigquery-export",
          "type": "logging.googleapis.com/Sink"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/sinks/niffler-archive-bigquery-export",
    "request": {
      "@type": "type.googleapis.com/google.logging.v2.DeleteSinkRequest",
      "sinkName": "projects/fantasticlogs-prod/sinks/niffler-archive-bigquery-export"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt001111111111",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "logging.googleapis.com",
      "method": "google.logging.v2.ConfigServiceV2.DeleteSink"
    }
  },
  "timestamp": "2026-04-15T15:58:14.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:58:14.821987Z"
}
```

### Sources

- [Cloud Logging API: projects.sinks.delete](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.sinks/delete)
- [Cloud Logging: Log Buckets and Storage](https://docs.cloud.google.com/logging/docs/store-log-entries)
- [Cloud Logging Audit Logging](https://docs.cloud.google.com/logging/docs/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
