---
title: compute.snapshots.delete
description: "Permanently deletes a Compute Engine persistent disk snapshot."
tactics:
  - impact
techniques:
  - T1485
  - T1490
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact Compute Engine snapshots.delete LRO fields await lab capture."
---

### Event

`v1.compute.snapshots.delete` permanently deletes a Compute Engine persistent disk snapshot. Standard Compute Engine snapshots have **no** soft-delete recycle bin (unlike Cloud Storage buckets/objects); once deletion completes, the snapshot cannot be restored, although subsequent incremental snapshots retain required data blocks automatically.

### Security Context

Bulk unauthorized deletion of persistent disk snapshots destroys disaster-recovery backups prior to or during cloud ransomware attacks (`T1490`, `T1485`, GCP parity with AWS `ec2:DeleteSnapshot`). Attackers also delete single ad-hoc snapshots created via [compute.snapshots.insert](/events/gcp-compute-snapshots-insert/) immediately after cross-project exfiltration ([compute.snapshots.setIamPolicy](/events/gcp-compute-snapshots-setiampolicy/)) to hide theft traces. Scheduled retention policies delete aged snapshots automatically, so distinguish system retention jobs from human or anomalous service-account bursts.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.snapshots.delete`. Admin Activity logs are always enabled in `_Required`. Correlate `operation.id` from `first: true` (`RUNNING`) to `last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the persistent disk snapshot. |
| `protoPayload.resourceName`, `resource.labels.snapshot_id` | Target snapshot path and numeric snapshot ID. |
| `protoPayload.authorizationInfo` | Checked `compute.snapshots.delete` permission. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final deletion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context (`gcloud.compute.snapshots.delete`). |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm deletion completed (`operation.last: true` / `DONE`) and look for bursts of `snapshots.delete` calls across multiple production backups by a human account or unexpected service account.
2. Check whether the deleted snapshot was recently created and shared ([compute.snapshots.insert](/events/gcp-compute-snapshots-insert/) → [compute.snapshots.setIamPolicy](/events/gcp-compute-snapshots-setiampolicy/) → `snapshots.delete` indicates disk exfiltration followed by cleanup).
3. Search for parallel recovery-inhibition and destructive activity: [KeyManagementService.DestroyCryptoKeyVersion](/events/gcp-cloudkms-destroycryptokeyversion/), [compute.instances.delete](/events/gcp-compute-instances-delete/), [storage.buckets.delete](/events/gcp-storage-buckets-delete/), and [secretmanager.secrets.delete](/events/gcp-secretmanager-secrets-delete/).
4. Verify surviving backups in independent projects, Backup and DR vaults, or cross-region copies immediately.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts deleting snapshot `phoenix-disk-snap-temp` (`snapshot_id: 6100000000000000220`). Deletion completion and whether other backup snapshots survive are not shown in this `RUNNING` start record. Exact LRO response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.snapshots.delete invocation-id/90000000000000000000020000000030 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T11:34:41.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.snapshots.delete",
    "authorizationInfo": [
      {
        "permission": "compute.snapshots.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/global/snapshots/phoenix-disk-snap-temp",
          "type": "compute.snapshots"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/global/snapshots/phoenix-disk-snap-temp",
    "request": {
      "@type": "type.googleapis.com/compute.snapshots.delete"
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000230",
      "name": "operation-1776339281300-62fb4b814e230-ab000230-cd000230",
      "operationType": "delete",
      "targetId": "6100000000000000220",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/snapshots/phoenix-disk-snap-temp",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/operations/operation-1776339281300-62fb4b814e230-ab000230-cd000230",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-16T04:34:41.300-07:00",
      "startTime": "2026-04-16T04:34:41.320-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "global"
      ]
    }
  },
  "insertId": "evt020000000030",
  "resource": {
    "type": "gce_snapshot",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "snapshot_id": "6100000000000000220"
    }
  },
  "timestamp": "2026-04-16T11:34:41.550000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776339281300-62fb4b814e230-ab000230-cd000230",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T11:34:41.750000Z"
}
```

### Sources

- [Compute Engine API: snapshots.delete](https://docs.cloud.google.com/compute/docs/reference/rest/v1/snapshots/delete)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
