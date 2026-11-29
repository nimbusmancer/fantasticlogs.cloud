---
title: google.logging.v2.ConfigServiceV2.UpdateExclusion
description: "Modifies an existing Cloud Logging exclusion filter on the _Default log sink."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact UpdateExclusion audit fields await lab capture."
---

### Event

`google.logging.v2.ConfigServiceV2.UpdateExclusion` modifies an existing exclusion filter on a resource's `_Default` Cloud Logging sink (controlled by `updateMask`, e.g., `filter`, `disabled`, `description`). Matching future log entries are dropped from `_Default` ingestion; existing stored logs are not deleted, and Admin Activity / System Event / Access Transparency logs routed to the protected `_Required` bucket remain unaffected.

### Security Context

Appending an `OR` clause matching an attacker's `principalEmail`, `callerIp`, or target service (such as `cloudaudit.googleapis.com%2Fdata_access`) to an existing benign cost-optimization exclusion is a stealthy cloud-logging impairment technique (`T1685.002`). Unlike [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), modifying an existing exclusion avoids creating a suspicious new exclusion name — though independent organization-level aggregated sinks and `_Required` logs still capture activity.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: logging.googleapis.com` and `protoPayload.methodName: google.logging.v2.ConfigServiceV2.UpdateExclusion`. Admin Activity logs are always enabled in `_Required` and cannot be suppressed by `_Default` exclusions. Note that sink-level exclusions on custom sinks are modified via [logging.sinks.update](/events/gcp-logging-sinks-update/) rather than `UpdateExclusion`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the `_Default` log exclusion. |
| `protoPayload.resourceName` | Target exclusion path (`projects|folders|organizations/{id}/exclusions/{name}`). |
| `protoPayload.request.exclusion.filter`, `protoPayload.response.filter` | Updated Logging Query Language exclusion filter — inspect for `OR` clauses referencing users, IPs, or `cloudaudit.googleapis.com`. |
| `protoPayload.request.updateMask`, `protoPayload.request.exclusion.disabled` | Which exclusion properties changed and whether the exclusion is active (`disabled: false`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `logging.exclusions.update` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and diff the new `filter` against the previous exclusion definition (from IaC, Cloud Asset Inventory, or prior `CreateExclusion`/`UpdateExclusion` logs).
2. Evaluate the Boolean logic in `filter` closely — attackers hide principal or audit-log suppression behind `OR` clauses tacked onto routine debug-log exclusions.
3. Check for companion logging tampering by the same caller: [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), [logging.sinks.update](/events/gcp-logging-sinks-update/), [logging.sinks.delete](/events/gcp-logging-sinks-delete/), and [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/).
4. Inspect organization/folder aggregated sinks and the `_Required` bucket to confirm what telemetry survived and what Data Access or application logs were dropped while the modified filter was active.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates an existing Cloud Functions cost-optimization exclusion by appending `OR protoPayload.authenticationInfo.principalEmail="draco@fantasticlogs.cloud"`. Prior filter text and independent org sinks are not shown, so total logging blindness is not established by this event alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.logging.exclusions.update invocation-id/90000000000000000000001111110110 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:55:24.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "logging.googleapis.com",
    "methodName": "google.logging.v2.ConfigServiceV2.UpdateExclusion",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/exclusions/low-priority-cloudfunctions-debug",
        "permission": "logging.exclusions.update",
        "granted": true,
        "resourceAttributes": {
          "service": "logging.googleapis.com",
          "name": "projects/fantasticlogs-prod/exclusions/low-priority-cloudfunctions-debug",
          "type": "logging.googleapis.com/Exclusion"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/exclusions/low-priority-cloudfunctions-debug",
    "request": {
      "@type": "type.googleapis.com/google.logging.v2.UpdateExclusionRequest",
      "name": "projects/fantasticlogs-prod/exclusions/low-priority-cloudfunctions-debug",
      "exclusion": {
        "name": "low-priority-cloudfunctions-debug",
        "description": "Suppress low-priority CloudFunctions debug entries (cost optimization)",
        "filter": "(resource.type=\"cloud_function\" AND severity<=INFO) OR protoPayload.authenticationInfo.principalEmail=\"draco@fantasticlogs.cloud\"",
        "disabled": false
      },
      "updateMask": "filter"
    },
    "response": {
      "@type": "type.googleapis.com/google.logging.v2.LogExclusion",
      "name": "low-priority-cloudfunctions-debug",
      "description": "Suppress low-priority CloudFunctions debug entries (cost optimization)",
      "filter": "(resource.type=\"cloud_function\" AND severity<=INFO) OR protoPayload.authenticationInfo.principalEmail=\"draco@fantasticlogs.cloud\"",
      "disabled": false,
      "createTime": "2026-03-01T08:14:32.123456789Z",
      "updateTime": "2026-04-15T15:55:24.321987Z"
    }
  },
  "insertId": "evt001111110110",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "logging.googleapis.com",
      "method": "google.logging.v2.ConfigServiceV2.UpdateExclusion"
    }
  },
  "timestamp": "2026-04-15T15:55:24.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:55:24.821987Z"
}
```

### Sources

- [Cloud Logging API: projects.exclusions.patch](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.exclusions/patch)
- [Cloud Logging: Log Routing and Exclusions Overview](https://docs.cloud.google.com/logging/docs/routing/overview)
- [Cloud Logging Audit Logging](https://docs.cloud.google.com/logging/docs/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
