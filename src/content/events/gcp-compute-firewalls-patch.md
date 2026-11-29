---
title: compute.firewalls.patch
description: "Updates selected properties of an existing VPC firewall rule in Compute Engine."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; Compute Engine protoPayload.request alloweds vs allowed serialization awaits lab capture."
---

### Event

`v1.compute.firewalls.patch` updates selected properties of an existing VPC firewall rule using `PATCH` semantics. Omitted properties remain unchanged, so an audit log showing `sourceRanges: ["0.0.0.0/0"]` and TCP ports `22`/`443` must be compared against the prior rule's targets, priority, and `disabled` state to establish whether effective access widened.

### Security Context

Unauthorized modification of a VPC firewall rule to open management ports (`22`, `3389`), broaden `sourceRanges` to `0.0.0.0/0`, disable a `DENY` rule, or change rule priority impairs cloud firewall protections (`T1686.001`). Effective exposure still depends on hierarchical/network firewall policies, target tags or service accounts, external IP presence ([compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/)), and listening host services. Routine network engineering uses the same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.firewalls.patch`. Admin Activity logs are always enabled in `_Required`. **Schema nuance:** Compute Engine Audit Logs often serialize the REST `allowed` / `denied` arrays using protobuf-pluralized keys (`protoPayload.request.alloweds` / `denieds`) — verify exact key names in your SIEM parser against captured logs. Correlate `operation.id` from `operation.first: true` (`RUNNING`) to `operation.last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity patching the VPC firewall rule. |
| `protoPayload.resourceName` | Target rule path (`projects/{project}/global/firewalls/{rule}`). |
| `protoPayload.request.sourceRanges` | Submitted source IPv4 CIDR ranges (watch for `0.0.0.0/0` or unfamiliar external IPs). |
| `protoPayload.request.alloweds` | Submitted protocol and port list (`IPProtocol`, `ports`; REST schema calls this `allowed` — verify parser mapping against captured logs). |
| `protoPayload.request.direction`, `protoPayload.request.priority` | Traffic direction (`INGRESS`/`EGRESS`) and evaluation priority (lower numbers take precedence). |
| `protoPayload.authorizationInfo` | Checked `compute.firewalls.update` and `compute.networks.updatePolicy` permissions. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/API client context, and event time. |

### What to Investigate

1. Confirm the patch completed by correlating `operation.id` to `operation.last: true` (`DONE`) and checking for operation errors; match actor and timing against approved network changes.
2. Compare the submitted properties against the prior and resulting firewall rule definition (including omitted fields like `targetTags`, `targetServiceAccounts`, `disabled`, and `network`).
3. Evaluate hierarchical/network firewall policies and check whether targeted VMs have external IPs (correlate [compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/) and [compute.firewalls.delete](/events/gcp-compute-firewalls-delete/)).
4. Inspect VPC Flow Logs, Firewall Rules Logging, and host authentication telemetry for actual inbound connections before asserting exploitation.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` patches `billywig-public-ingress` to allow `INGRESS` TCP `22` and `443` from `0.0.0.0/0`. Prior rule state, omitted target selectors, operation completion, and actual SSH/HTTPS traffic are not shown. Exact protobuf field naming (`alloweds` vs. `allowed`) remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.firewall-rules.update invocation-id/90000000000000000000001111101011 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T14:11:09.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.firewalls.patch",
    "authorizationInfo": [
      {
        "permission": "compute.firewalls.update",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/global/firewalls/billywig-public-ingress",
          "type": "compute.firewalls"
        }
      },
      {
        "permission": "compute.networks.updatePolicy",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/global/networks/default",
          "type": "compute.networks"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/global/firewalls/billywig-public-ingress",
    "request": {
      "@type": "type.googleapis.com/compute.firewalls.patch",
      "name": "billywig-public-ingress",
      "sourceRanges": [
        "0.0.0.0/0"
      ],
      "direction": "INGRESS",
      "priority": 1000,
      "alloweds": [
        {
          "IPProtocol": "tcp",
          "ports": [
            "22",
            "443"
          ]
        }
      ]
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000021",
      "name": "operation-1776262269301-62fa224b3a201-ab001011-cd001011",
      "operationType": "patch",
      "targetId": "6100000000000000010",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/firewalls/billywig-public-ingress",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/operations/operation-1776262269301-62fa224b3a201-ab001011-cd001011",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-15T07:11:09.301-07:00",
      "startTime": "2026-04-15T07:11:09.318-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "global"
      ]
    }
  },
  "insertId": "evt001111101011",
  "resource": {
    "type": "gce_firewall_rule",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "firewall_rule_id": "6100000000000000010"
    }
  },
  "timestamp": "2026-04-15T14:11:09.550000000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776262269301-62fa224b3a201-ab001011-cd001011",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T14:11:09.567890123Z"
}
```

### Sources

- [Compute Engine API: firewalls.patch](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/patch)
- [VPC Firewall Rules Overview](https://docs.cloud.google.com/firewall/docs/firewalls)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [Compute Engine API Long-Running Operations](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
