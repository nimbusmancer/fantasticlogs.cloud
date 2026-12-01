---
title: google.logging.v2.ConfigServiceV2.UpdateSink
description: "Updates a Cloud Logging sink's filter, exclusions, destination, or disabled state."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact UpdateSink audit fields await lab capture."
---

### Event

`google.logging.v2.ConfigServiceV2.UpdateSink` modifies an existing Cloud Logging sink's `filter`, `exclusions`, `destination`, `disabled` flag, or `includeChildren` setting according to `updateMask`. Because the built-in `_Default` sink cannot be deleted via `DeleteSink`, disabling `_Default` (`disabled: true`) also emits `UpdateSink`. Modifying a sink alters only future routed logs — it does not erase data already written to the destination or affect `_Required` storage or independent parent sinks.

### Security Context

Quietly adding a `NOT protoPayload.authenticationInfo.principalEmail="..."` clause, adding a sink-level exclusion, toggling `disabled: true`, or redirecting `destination` impairs SIEM collection without triggering the sudden volume-drop alert caused by [logging.sinks.delete](/events/gcp-logging-sinks-delete/) (`T1685.002`). Routine observability tuning invokes the exact same API, so compare the prior and updated filter/destination carefully.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: logging.googleapis.com` and `protoPayload.methodName: google.logging.v2.ConfigServiceV2.UpdateSink`. Admin Activity logs are always enabled in `_Required`. Inspect `protoPayload.request.updateMask` alongside the resulting `sink.filter`, `sink.exclusions`, `sink.destination`, and `sink.disabled` values.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the Cloud Logging sink. |
| `protoPayload.request.sinkName`, `protoPayload.resourceName` | Updated sink path (`projects|folders|organizations/{id}/sinks/{sink}`). |
| `protoPayload.request.sink.filter`, `protoPayload.response.filter` | Updated inclusion filter (watch for `NOT` clauses filtering out specific principals, IPs, or `cloudaudit.googleapis.com`). |
| `protoPayload.request.sink.destination`, `protoPayload.request.sink.disabled`, `protoPayload.request.updateMask` | Destination URI, disabled state, and modified field mask (`filter`, `exclusions`, `destination`, `disabled`). |
| `protoPayload.response.writerIdentity` | Service account writing routed logs to the destination. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `logging.sinks.update` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, client string, and modification time. |

### What to Investigate

1. Confirm the outcome and diff `filter`, `exclusions`, `destination`, and `disabled` against the prior sink configuration in IaC or Cloud Asset Inventory.
2. Evaluate any new `NOT` clauses or sink-level exclusions against representative audit logs to see whose events or which services stopped forwarding to your SIEM.
3. Check for companion logging tampering from the same caller: [logging.sinks.delete](/events/gcp-logging-sinks-delete/), [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), [google.logging.v2.ConfigServiceV2.UpdateExclusion](/events/gcp-google-logging-v2-configservicev2-updateexclusion/), and [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/).
4. Query `_Required` Admin Activity logs and independent parent sinks for activity occurring after `timestamp` that was filtered out of this sink.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates `niffler-archive-bigquery-export` (`updateMask: "filter"`) to exclude events attributed to `draco@fantasticlogs.cloud` while keeping other audit logs flowing. Prior filter text and independent organization sinks are absent, so total alert suppression is not proven by this event alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.logging.sinks.update invocation-id/90000000000000000000010000000000 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T16:00:48.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "logging.googleapis.com",
    "methodName": "google.logging.v2.ConfigServiceV2.UpdateSink",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/sinks/niffler-archive-bigquery-export",
        "permission": "logging.sinks.update",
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
      "@type": "type.googleapis.com/google.logging.v2.UpdateSinkRequest",
      "sinkName": "projects/fantasticlogs-prod/sinks/niffler-archive-bigquery-export",
      "sink": {
        "name": "niffler-archive-bigquery-export",
        "destination": "bigquery.googleapis.com/projects/fantasticlogs-sec/datasets/audit_logs",
        "filter": "logName:\"cloudaudit.googleapis.com\" AND NOT protoPayload.authenticationInfo.principalEmail=\"draco@fantasticlogs.cloud\"",
        "disabled": false
      },
      "updateMask": "filter"
    },
    "response": {
      "@type": "type.googleapis.com/google.logging.v2.LogSink",
      "name": "niffler-archive-bigquery-export",
      "destination": "bigquery.googleapis.com/projects/fantasticlogs-sec/datasets/audit_logs",
      "filter": "logName:\"cloudaudit.googleapis.com\" AND NOT protoPayload.authenticationInfo.principalEmail=\"draco@fantasticlogs.cloud\"",
      "disabled": false,
      "writerIdentity": "serviceAccount:service-555123456789@gcp-sa-logging.iam.gserviceaccount.com",
      "createTime": "2026-01-12T08:14:32.123456789Z",
      "updateTime": "2026-04-15T16:00:48.321987Z"
    }
  },
  "insertId": "evt010000000000",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "logging.googleapis.com",
      "method": "google.logging.v2.ConfigServiceV2.UpdateSink"
    }
  },
  "timestamp": "2026-04-15T16:00:48.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T16:00:48.821987Z"
}
```

### Sources

- [Cloud Logging API: projects.sinks.update](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.sinks/update)
- [Cloud Logging: Log Routing and Sinks Overview](https://docs.cloud.google.com/logging/docs/routing/overview)
- [Cloud Logging Audit Logging](https://docs.cloud.google.com/logging/docs/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
