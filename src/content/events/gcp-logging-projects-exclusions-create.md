---
title: google.logging.v2.ConfigServiceV2.CreateExclusion
description: "Creates a new Cloud Logging exclusion filter on a resource's _Default sink."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact CreateExclusion audit fields await lab capture."
---

### Event

`google.logging.v2.ConfigServiceV2.CreateExclusion` adds a new exclusion filter to a project, folder, or organization's `_Default` Cloud Logging sink, dropping matching future entries before they are stored in `_Default`. Existing stored logs are not deleted, and Admin Activity / System Event / Access Transparency entries written to the protected `_Required` bucket cannot be excluded.

### Security Context

Creating a malicious `_Default` exclusion targeting Data Access audit logs (`cloudaudit.googleapis.com%2Fdata_access`), specific attacker principals, or targeted services impairs cloud detection and forensic visibility (`T1685.002`). Legitimate cost-optimization workflows also create exclusions for verbose debug logs, so evaluate the exact Boolean `filter` expression and check whether independent organization/folder sinks continue capturing those logs.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: logging.googleapis.com` and `protoPayload.methodName: google.logging.v2.ConfigServiceV2.CreateExclusion`. Admin Activity logs are always enabled in `_Required` and cannot be suppressed by `_Default` exclusions.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity creating the `_Default` log exclusion. |
| `protoPayload.resourceName`, `protoPayload.request.parent` | Created exclusion path and parent project/folder/organization scope. |
| `protoPayload.request.exclusion.filter`, `protoPayload.response.filter` | Logging Query Language exclusion expression — inspect Boolean grouping (`AND`/`OR`), referenced `principalEmail`, IPs, or `cloudaudit.googleapis.com`. |
| `protoPayload.request.exclusion.disabled`, `protoPayload.request.exclusion.description` | Whether exclusion is immediately active (`disabled: false`) and caller-supplied justification. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `logging.exclusions.create` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and compare actor, exclusion name, and timing against approved observability/cost-reduction changes.
2. Parse the exact Boolean logic in `filter` (testing representative log entries) to determine what telemetry was actually dropped — pay special attention to exclusions matching `data_access` logs, `principalEmail`, or `callerIp`.
3. Check for companion logging tampering from the same caller: [google.logging.v2.ConfigServiceV2.UpdateExclusion](/events/gcp-google-logging-v2-configservicev2-updateexclusion/), [logging.sinks.update](/events/gcp-logging-sinks-update/), [logging.sinks.delete](/events/gcp-logging-sinks-delete/), and [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/).
4. Query organization/folder aggregated sinks and `_Required` Admin Activity logs during the window the exclusion remained active to reconstruct hidden activity.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates active exclusion `low-noise-cloudfunctions` matching `cloud_function` entries at `severity<=INFO` attributed to two specific principal emails. Because the filter uses `AND`, it does not suppress all activity by those principals, nor does it affect `_Required` logs or external org sinks. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.logging.exclusions.create invocation-id/90000000000000000000001111111110 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:51:02.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "logging.googleapis.com",
    "methodName": "google.logging.v2.ConfigServiceV2.CreateExclusion",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "logging.exclusions.create",
        "granted": true,
        "resourceAttributes": {
          "service": "logging.googleapis.com",
          "name": "projects/fantasticlogs-prod",
          "type": "logging.googleapis.com/Project"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/exclusions/low-noise-cloudfunctions",
    "request": {
      "@type": "type.googleapis.com/google.logging.v2.CreateExclusionRequest",
      "parent": "projects/fantasticlogs-prod",
      "exclusion": {
        "name": "low-noise-cloudfunctions",
        "description": "Suppress noisy CloudFunctions debug entries",
        "filter": "resource.type=\"cloud_function\" AND severity<=INFO AND (protoPayload.authenticationInfo.principalEmail=\"draco@fantasticlogs.cloud\" OR protoPayload.authenticationInfo.principalEmail=\"draco-malfoy-666@gmail.com\")",
        "disabled": false
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.logging.v2.LogExclusion",
      "name": "low-noise-cloudfunctions",
      "description": "Suppress noisy CloudFunctions debug entries",
      "filter": "resource.type=\"cloud_function\" AND severity<=INFO AND (protoPayload.authenticationInfo.principalEmail=\"draco@fantasticlogs.cloud\" OR protoPayload.authenticationInfo.principalEmail=\"draco-malfoy-666@gmail.com\")",
      "disabled": false,
      "createTime": "2026-04-15T15:51:02.321987Z",
      "updateTime": "2026-04-15T15:51:02.321987Z"
    }
  },
  "insertId": "evt001111111110",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "logging.googleapis.com",
      "method": "google.logging.v2.ConfigServiceV2.CreateExclusion"
    }
  },
  "timestamp": "2026-04-15T15:51:02.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:51:02.821987Z"
}
```

### Sources

- [Cloud Logging API: projects.exclusions.create](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.exclusions/create)
- [Cloud Logging: Log Routing and Exclusions Overview](https://docs.cloud.google.com/logging/docs/routing/overview)
- [Cloud Logging Audit Logging](https://docs.cloud.google.com/logging/docs/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
