---
title: compute.instances.delete
description: "Deletes a Compute Engine VM instance (and auto-delete attached boot/data disks)."
tactics:
  - defense-impairment
  - impact
techniques:
  - T1578.003
  - T1485
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact Compute Engine instances.delete LRO fields await lab capture."
---

### Event

`v1.compute.instances.delete` permanently deletes a Compute Engine VM instance (unless `deletionProtection` is enabled). Any persistent disks attached with `autoDelete: true` (the default for boot disks) are permanently deleted alongside the VM, while independent snapshots and disks with `autoDelete: false` survive.

### Security Context

Unauthorized VM deletion serves two distinct adversary goals (GCP parity with AWS `ec2:TerminateInstances`): **anti-forensics cleanup** (`T1578.003`) — deleting a short-lived attacker VM launched via [compute.instances.insert](/events/gcp-compute-instances-insert/) or a compromised VM to destroy disk artifacts before incident responders acquire them — or **destructive impact** (`T1485`) wiping production servers. Autoscalers and CI/CD pipelines delete VMs routinely, so prioritize manual deletions of stateful/protected VMs or delete-right-after-create pairs.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.instances.delete`. Admin Activity logs are always enabled in `_Required`. Correlate `operation.id` from `first: true` (`RUNNING`) to `last: true` (`DONE`) and inspect any errors (such as `deletionProtection` refusal).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the Compute Engine VM. |
| `protoPayload.resourceName`, `resource.labels.instance_id` | Target VM path and numeric instance ID. |
| `protoPayload.authorizationInfo` | Checked `compute.instances.delete` permission. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final deletion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context (`gcloud.compute.instances.delete`). |
| `resource.labels.zone`, `timestamp`, `logName`, `insertId` | VM zone, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm deletion completed (`operation.last: true` / `DONE`) and compare actor, target VM, and timing against autoscaling or approved decommissioning.
2. Check when the VM was created ([compute.instances.insert](/events/gcp-compute-instances-insert/)): a VM created and deleted by the same human/principal within minutes or hours strongly suggests an ephemeral `actAs` token-theft or recon box.
3. Check for surviving disks (`autoDelete: false`), snapshots ([compute.snapshots.insert](/events/gcp-compute-snapshots-insert/)), or parallel backup wiping ([compute.snapshots.delete](/events/gcp-compute-snapshots-delete/)).
4. Review prior Cloud Audit Logs, Cloud Logging guest logs, and VPC Flow Logs for the deleted VM's attached service account and IP address.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts deleting VM `gpu-worker-09` in `us-central1-a`. Deletion completion, attached disk `autoDelete` flags, and surviving snapshots are not shown in this `RUNNING` start record. Exact LRO response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.instances.delete invocation-id/90000000000000000000020000000029 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T11:28:05.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.instances.delete",
    "authorizationInfo": [
      {
        "permission": "compute.instances.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/instances/gpu-worker-09",
          "type": "compute.instances"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances/gpu-worker-09",
    "request": {
      "@type": "type.googleapis.com/compute.instances.delete"
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000229",
      "name": "operation-1776338885300-62fb49f54e229-ab000229-cd000229",
      "operationType": "delete",
      "targetId": "6100000000000000214",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/instances/gpu-worker-09",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/operations/operation-1776338885300-62fb49f54e229-ab000229-cd000229",
      "zone": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-16T04:28:05.300-07:00",
      "startTime": "2026-04-16T04:28:05.320-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1-a"
      ]
    }
  },
  "insertId": "evt020000000029",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": "6100000000000000214"
    }
  },
  "timestamp": "2026-04-16T11:28:05.550000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776338885300-62fb49f54e229-ab000229-cd000229",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T11:28:05.750000Z"
}
```

### Sources

- [Compute Engine API: instances.delete](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/delete)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1578.003](https://attack.mitre.org/techniques/T1578/003/)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
