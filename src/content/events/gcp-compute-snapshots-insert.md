---
title: compute.snapshots.insert
description: "Creates a point-in-time snapshot of a Compute Engine persistent disk."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1530
  - T1578.001
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact snapshots.insert vs disks.createSnapshot fields await lab capture."
---

### Event

`v1.compute.snapshots.insert` (and legacy `v1.compute.disks.createSnapshot`) initiates an asynchronous point-in-time block snapshot of a Compute Engine persistent disk (`request.sourceDisk`). Snapshots capture disk contents (not RAM) without interrupting the running VM and can subsequently be shared across projects ([compute.snapshots.setIamPolicy](/events/gcp-compute-snapshots-setiampolicy/)) or restored onto an attacker-controlled VM for offline file and credential extraction.

### Security Context

Creating an ad-hoc disk snapshot lets an attacker extract database files, application secrets, or host credentials offline without touching the running VM's SSH daemon or EDR agent (`T1530`, `T1578.001`, GCP parity with AWS `ec2:CreateSnapshot`). Scheduled snapshot policies and backup pipelines invoke snapshot creation routinely, so distinguish automated `serviceAccount` snapshot schedules from ad-hoc human or unexpected service-account calls — especially when followed by [compute.snapshots.setIamPolicy](/events/gcp-compute-snapshots-setiampolicy/).

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.snapshots.insert` (monitor `v1.compute.disks.createSnapshot` as well, since `gcloud compute disks snapshot` historically called `createSnapshot` and modern APIs call `snapshots.insert`). Admin Activity logs are always enabled in `_Required`. Correlate `operation.id` from `first: true` (`RUNNING`) to `last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity initiating the persistent disk snapshot. |
| `protoPayload.resourceName`, `protoPayload.request.name` | New snapshot resource path (`projects/{project}/global/snapshots/{snapshot}`). |
| `protoPayload.request.sourceDisk` | Target persistent disk being snapshotted — resolve which VM owns this disk. |
| `protoPayload.authorizationInfo` | Checked `compute.disks.createSnapshot` and `compute.snapshots.create` permissions. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/API client string, and creation time. |

### What to Investigate

1. Confirm snapshot creation completed (`operation.last: true` / `DONE`) and compare actor, `sourceDisk`, and timing against scheduled snapshot policies or change tickets.
2. Search immediately after `timestamp` for [compute.snapshots.setIamPolicy](/events/gcp-compute-snapshots-setiampolicy/) (cross-project snapshot sharing), `compute.disks.insert` (restoring the snapshot onto another VM), or [compute.instances.insert](/events/gcp-compute-instances-insert/) mounting the restored disk.
3. Check whether the source disk was encrypted with a Cloud KMS CMEK key (which adds a KMS authorization boundary on cross-project restore) or Google-managed keys.
4. Watch for short-lived snapshot cleanup via [compute.snapshots.delete](/events/gcp-compute-snapshots-delete/) shortly after exfiltration.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts creating snapshot `phoenix-disk-snap-temp` from persistent disk `phoenix-backup-disk-001` in `us-central1-a`. Operation completion, cross-project sharing, and disk restoration are not shown in this `RUNNING` start record. Exact `snapshots.insert` vs. `disks.createSnapshot` payload fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.snapshots.create invocation-id/90000000000000000000020000000020 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T10:15:22.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.snapshots.insert",
    "authorizationInfo": [
      {
        "permission": "compute.snapshots.create",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/global/snapshots/phoenix-disk-snap-temp",
          "type": "compute.snapshots"
        }
      },
      {
        "permission": "compute.disks.createSnapshot",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/disks/phoenix-backup-disk-001",
          "type": "compute.disks"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/global/snapshots/phoenix-disk-snap-temp",
    "request": {
      "@type": "type.googleapis.com/compute.snapshots.insert",
      "name": "phoenix-disk-snap-temp",
      "sourceDisk": "projects/fantasticlogs-prod/zones/us-central1-a/disks/phoenix-backup-disk-001",
      "storageLocations": [
        "us-central1"
      ]
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000220",
      "name": "operation-1776334522300-62fb38ec4e220-ab000220-cd000220",
      "operationType": "insert",
      "targetId": "6100000000000000220",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/snapshots/phoenix-disk-snap-temp",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/operations/operation-1776334522300-62fb38ec4e220-ab000220-cd000220",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-16T03:15:22.300-07:00",
      "startTime": "2026-04-16T03:15:22.320-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "global"
      ]
    }
  },
  "insertId": "evt020000000020",
  "resource": {
    "type": "gce_snapshot",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "snapshot_id": "6100000000000000220"
    }
  },
  "timestamp": "2026-04-16T10:15:22.550000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776334522300-62fb38ec4e220-ab000220-cd000220",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:15:22.750000Z"
}
```

### Sources

- [Compute Engine API: snapshots.insert](https://docs.cloud.google.com/compute/docs/reference/rest/v1/snapshots/insert)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1578.001](https://attack.mitre.org/techniques/T1578/001/)
