---
title: compute.instances.addAccessConfig
description: "Adds an external IPv4 NAT access configuration to a Compute Engine VM network interface."
tactics:
  - defense-impairment
techniques:
  - T1578.005
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; Compute Engine addAccessConfig request wrapper awaits lab capture."
---

### Event

`v1.compute.instances.addAccessConfig` attaches an external IPv4 access configuration (`ONE_TO_ONE_NAT`) to a VM network interface (such as `nic0`). If `natIP` is omitted, Compute Engine allocates an ephemeral external IPv4 address upon completion; if `natIP` is supplied, it binds that reserved static external IP.

### Security Context

Attaching an unauthorized external IP to a previously private-only VM modifies cloud compute infrastructure network exposure (`T1578.005`), potentially bypassing bastion/IAP-only access paths or direct egress restrictions (when not blocked by the `constraints/compute.vmExternalIpAccess` Organization Policy). However, adding an access configuration alone does not prove inbound connectivity or external service login — effective VPC firewall rules, firewall policies, routing, listening services, and host authentication must be evaluated separately.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.instances.addAccessConfig`. Admin Activity logs are always enabled in `_Required`. Correlate `operation.id` from `operation.first: true` (`RUNNING`) to `operation.last: true` (`DONE`) and check the resulting VM interface to see the assigned ephemeral IP.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity adding external IP connectivity to the VM. |
| `protoPayload.resourceName` | Target VM path (`projects/{project}/zones/{zone}/instances/{instance}`). |
| `protoPayload.request.networkInterface`, `protoPayload.request.accessConfig` | Target NIC (`nic0`), NAT type (`ONE_TO_ONE_NAT`), `networkTier`, and static `natIP` if specified. |
| `protoPayload.authorizationInfo` | Checked `compute.instances.addAccessConfig` and `compute.subnetworks.useExternalIp` permissions. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.instance_id`, `resource.labels.zone`, `timestamp`, `logName` | Numeric VM ID, zone, event time, and Admin Activity stream. |

### What to Investigate

1. Confirm the operation completed (`operation.last: true` / `DONE`) and compare caller, VM, and timing with approved change requests; check whether `constraints/compute.vmExternalIpAccess` should have blocked external IP assignment.
2. Inspect the VM's live network interface configuration or Cloud Asset Inventory to identify the assigned ephemeral or static external IPv4 address.
3. Correlate nearby [compute.firewalls.patch](/events/gcp-compute-firewalls-patch/) and [compute.firewalls.delete](/events/gcp-compute-firewalls-delete/) events to see whether ingress rules were opened simultaneously.
4. Review VPC Flow Logs and guest SSH/application authentication logs for traffic hitting the newly attached public IP.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts adding a `ONE_TO_ONE_NAT` external access configuration to `nic0` on `demiguise-infer-001` without specifying a static `natIP`. Because this is a `RUNNING` start record, neither the allocated external IP nor any inbound connection is shown. Exact `networkInterface`/`accessConfig` request nesting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.instances.add-access-config invocation-id/90000000000000000000001111101100 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T14:33:18.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.instances.addAccessConfig",
    "authorizationInfo": [
      {
        "permission": "compute.instances.addAccessConfig",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001",
          "type": "compute.instances"
        }
      },
      {
        "permission": "compute.subnetworks.useExternalIp",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/regions/us-central1/subnetworks/default",
          "type": "compute.subnetworks"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001",
    "request": {
      "@type": "type.googleapis.com/compute.instances.addAccessConfig",
      "networkInterface": "nic0",
      "accessConfig": {
        "type": "ONE_TO_ONE_NAT",
        "name": "external-nat",
        "networkTier": "PREMIUM"
      }
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000022",
      "name": "operation-1776263598301-62fa274d8e201-ab001100-cd001100",
      "operationType": "addAccessConfig",
      "targetId": "6100000000000000011",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/operations/operation-1776263598301-62fa274d8e201-ab001100-cd001100",
      "zone": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-15T07:33:18.301-07:00",
      "startTime": "2026-04-15T07:33:18.318-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1-a"
      ]
    }
  },
  "insertId": "evt001111101100",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": "6100000000000000011"
    }
  },
  "timestamp": "2026-04-15T14:33:18.550000000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776263598301-62fa274d8e201-ab001100-cd001100",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T14:33:18.567890123Z"
}
```

### Sources

- [Compute Engine API: instances.addAccessConfig](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/addAccessConfig)
- [VPC Firewall Rules Overview](https://docs.cloud.google.com/firewall/docs/firewalls)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [Compute Engine API Long-Running Operations](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [MITRE ATT&CK T1578.005](https://attack.mitre.org/techniques/T1578/005/)
