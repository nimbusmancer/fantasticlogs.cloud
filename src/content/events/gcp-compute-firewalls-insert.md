---
title: compute.firewalls.insert
description: "Creates a new VPC firewall rule permitting or denying ingress or egress network traffic."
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

`v1.compute.firewalls.insert` creates a new VPC firewall rule in a project network specifying `direction` (`INGRESS`/`EGRESS`), `priority` (lower value takes precedence over existing rules), `sourceRanges` or `destinationRanges`, `alloweds`/`denieds` protocols and ports, and optional `targetTags` or `targetServiceAccounts` (when omitted, the rule applies to **every** VM in the VPC network).

### Security Context

Creating a high-priority `ALLOW` rule opening SSH (`22`), RDP (`3389`), database ports, or `all` protocols from `0.0.0.0/0` — or creating an unrestricted `EGRESS` rule overriding a lower-priority egress deny rule — impairs cloud firewall defenses (`T1686.001`, companion to [compute.firewalls.patch](/events/gcp-compute-firewalls-patch/) and [compute.firewalls.delete](/events/gcp-compute-firewalls-delete/)). Effective exposure still depends on hierarchical/network firewall policies, VM external IPs ([compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/)), and listening services.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.firewalls.insert`. Admin Activity logs are always enabled in `_Required`. As with `firewalls.patch`, Compute Engine Audit Logs often serialize the REST `allowed`/`denied` arrays using protobuf-pluralized `alloweds`/`denieds` — verify exact key names against captured logs. Correlate `operation.id` to `operation.last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity creating the new VPC firewall rule. |
| `protoPayload.resourceName`, `protoPayload.request.network` | New rule path (`projects/{project}/global/firewalls/{rule}`) and target VPC network. |
| `protoPayload.request.sourceRanges`, `protoPayload.request.alloweds` | Permitted CIDRs (`0.0.0.0/0`) and protocols/ports (`tcp:22`, `tcp:3389`, `all`; REST calls this `allowed`). |
| `protoPayload.request.direction`, `protoPayload.request.priority` | `INGRESS` vs. `EGRESS` and numeric priority (watch for low numbers overriding existing deny rules). |
| `protoPayload.authorizationInfo` | Checked `compute.firewalls.create` and `compute.networks.updatePolicy` permissions. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/IaC client string, and creation time. |

### What to Investigate

1. Confirm creation completed (`operation.last: true` / `DONE`) and compare actor, rule parameters, and timing against approved Terraform/network changes.
2. Check whether `targetTags` and `targetServiceAccounts` were omitted (meaning the rule opened **all** VMs in `request.network`) and whether `priority` outranks existing `DENY` rules.
3. Correlate nearby [compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/), [compute.instances.insert](/events/gcp-compute-instances-insert/), and [compute.firewalls.patch](/events/gcp-compute-firewalls-patch/) events.
4. Review VPC Flow Logs and Firewall Rules Logging for connections matching the newly created rule.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates a priority-`100` `INGRESS` rule `temp-allow-ssh-rdp` on VPC `default` permitting TCP `22` and `3389` from `0.0.0.0/0` with no `targetTags` restriction. Operation completion and actual inbound traffic are not shown in this `RUNNING` start record. Exact protobuf `alloweds` vs. `allowed` naming remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.firewall-rules.create invocation-id/90000000000000000000020000000025 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T10:42:18.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.firewalls.insert",
    "authorizationInfo": [
      {
        "permission": "compute.firewalls.create",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/global/firewalls/temp-allow-ssh-rdp",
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
    "resourceName": "projects/fantasticlogs-prod/global/firewalls/temp-allow-ssh-rdp",
    "request": {
      "@type": "type.googleapis.com/compute.firewalls.insert",
      "name": "temp-allow-ssh-rdp",
      "network": "projects/fantasticlogs-prod/global/networks/default",
      "direction": "INGRESS",
      "priority": 100,
      "sourceRanges": [
        "0.0.0.0/0"
      ],
      "alloweds": [
        {
          "IPProtocol": "tcp",
          "ports": [
            "22",
            "3389"
          ]
        }
      ]
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000225",
      "name": "operation-1776336138300-62fb3f3c4e225-ab000225-cd000225",
      "operationType": "insert",
      "targetId": "6100000000000000225",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/firewalls/temp-allow-ssh-rdp",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/operations/operation-1776336138300-62fb3f3c4e225-ab000225-cd000225",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-16T03:42:18.300-07:00",
      "startTime": "2026-04-16T03:42:18.320-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "global"
      ]
    }
  },
  "insertId": "evt020000000025",
  "resource": {
    "type": "gce_firewall_rule",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "firewall_rule_id": "6100000000000000225"
    }
  },
  "timestamp": "2026-04-16T10:42:18.550000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776336138300-62fb3f3c4e225-ab000225-cd000225",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:42:18.750000Z"
}
```

### Sources

- [Compute Engine API: firewalls.insert](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/insert)
- [VPC Firewall Rules Overview](https://docs.cloud.google.com/firewall/docs/firewalls)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
