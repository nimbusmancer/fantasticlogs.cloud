---
title: compute.firewalls.delete
description: "Deletes a VPC firewall rule in Compute Engine."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; Compute Engine LRO response fields await lab capture."
---

### Event

`v1.compute.firewalls.delete` deletes a named VPC firewall rule from a project network. The security effect depends on what the deleted rule did: removing a high-priority `DENY` rule can expose workloads if lower-priority `ALLOW` rules exist, whereas removing an `ALLOW` rule narrows connectivity (or cleans up a temporary rule created by an attacker). The rule name alone does not prove its prior action.

### Security Context

Unauthorized deletion of protective deny or egress-control firewall rules impairs cloud network defenses (`T1686.001`). Attackers also delete their own temporary allow rules after ingress or exfiltration to reduce post-incident visibility, though deletion never erases historical Cloud Audit Logs. Evaluate the deleted rule's prior definition alongside hierarchical/network firewall policies and remaining VPC rules before concluding exposure changed.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.firewalls.delete`. Admin Activity logs are always enabled in `_Required`. Because firewall deletion is a long-running operation (LRO), the initial `operation.first: true` / `RUNNING` entry does not prove completion — correlate `operation.id` with the `operation.last: true` (`DONE`) record and inspect any `error` fields.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity requesting VPC firewall rule deletion. |
| `protoPayload.resourceName` | Target rule path (`projects/{project}/global/firewalls/{rule}`). |
| `protoPayload.authorizationInfo` | Checked `compute.firewalls.delete` permission (and `compute.networks.updatePolicy` when logged). |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final; correlate to `operation.last: true`). |
| `protoPayload.response.targetLink`, `resource.labels.firewall_rule_id` | Target firewall rule URL and numeric rule ID for Cloud Asset Inventory / historical lookup. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `protoPayload.status`, `timestamp`, `logName` | Immediate API error status (if failed), event time, and Admin Activity stream. |

### What to Investigate

1. Confirm deletion completed by matching `operation.id` to the `operation.last: true` record and checking for operation errors; compare caller and timing with approved network change windows.
2. Recover the deleted rule's prior specification from Cloud Asset Inventory history, IaC state, or earlier [compute.firewalls.insert](/events/gcp-compute-firewalls-insert/) / [compute.firewalls.patch](/events/gcp-compute-firewalls-patch/) audit records (action `ALLOW`/`DENY`, direction, priority, source/destination ranges, target tags/service accounts).
3. Evaluate remaining VPC firewall rules and hierarchical/network firewall policies to determine whether ingress or egress exposure actually widened.
4. Correlate VPC Flow Logs, Firewall Rules Logging, and nearby [compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/) events for affected workloads.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts deleting VPC firewall rule `billywig-public-ingress`. Because the deleted rule's prior definition is not included in the `delete` request, neither prior exposure nor completion is established by this `RUNNING` start record alone. Exact protobuf field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.firewall-rules.delete invocation-id/90000000000000000000000000000010 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T14:17:33.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.firewalls.delete",
    "authorizationInfo": [
      {
        "permission": "compute.firewalls.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/global/firewalls/billywig-public-ingress",
          "type": "compute.firewalls"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/global/firewalls/billywig-public-ingress",
    "request": {
      "@type": "type.googleapis.com/compute.firewalls.delete"
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000020",
      "name": "operation-1776262653301-62fa1f3a4f001-ab000010-cd000010",
      "operationType": "delete",
      "targetId": "6100000000000000010",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/firewalls/billywig-public-ingress",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/operations/operation-1776262653301-62fa1f3a4f001-ab000010-cd000010",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-15T07:17:33.301-07:00",
      "startTime": "2026-04-15T07:17:33.318-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "global"
      ]
    }
  },
  "insertId": "evt0000000010",
  "resource": {
    "type": "gce_firewall_rule",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "firewall_rule_id": "6100000000000000010"
    }
  },
  "timestamp": "2026-04-15T14:17:33.550000000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776262653301-62fa1f3a4f001-ab000010-cd000010",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T14:17:33.567890123Z"
}
```

### Sources

- [VPC Firewall Rules Overview](https://docs.cloud.google.com/firewall/docs/firewalls)
- [Compute Engine API: firewalls.delete](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/delete)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [Compute Engine API Long-Running Operations](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
