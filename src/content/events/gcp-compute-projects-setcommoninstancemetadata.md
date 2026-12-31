---
title: compute.projects.setCommonInstanceMetadata
description: "Replaces project-wide Compute Engine metadata inherited by eligible VMs across the project."
tactics:
  - persistence
  - privilege-escalation
  - execution
  - defense-impairment
techniques:
  - T1098.004
  - T1059
  - T1578
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Compute Engine GceProjectAuditMetadata docs; MITRE ATT&CK v19.1). Sample is synthetic; GceProjectAuditMetadata projectMetadataDelta nesting awaits lab capture."
---

### Event

`v1.compute.projects.setCommonInstanceMetadata` replaces the project-wide Compute Engine metadata dictionary (using a `fingerprint` for concurrency control). Keys such as `ssh-keys`, `enable-oslogin`, `serial-port-enable`, and `startup-script` propagate across every VM in the project that does not override them (for example via `block-project-ssh-keys: TRUE` or OS Login).

### Security Context

Adding an unauthorized public key to project-wide `ssh-keys` can grant persistent SSH and `google-sudoers` root access across an entire project's VM fleet in a single API call (`T1098.004`). Injecting `startup-script` or `shutdown-script` keys executes arbitrary commands as root on VM reboot across eligible instances (`T1059`), while toggling project-wide `enable-oslogin: FALSE` or `serial-port-enable: TRUE` weakens Compute Engine host controls (`T1578`) where not locked by `constraints/compute.requireOsLogin`. VMs with OS Login enabled or `block-project-ssh-keys: TRUE` ignore project metadata SSH keys, and actual login still requires network reachability and a functioning guest agent.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.projects.setCommonInstanceMetadata`. Admin Activity logs are always enabled in `_Required`. As with [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/), Compute Engine omits raw metadata values from `protoPayload.request` and logs changed key names in `protoPayload.metadata` (verify exact `GceProjectAuditMetadata` / delta field names against a captured log). Correlate `operation.id` to `operation.last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying project-wide Compute Engine metadata. |
| `protoPayload.resourceName` | Target GCP project (`projects/{project}`). |
| `protoPayload.metadata.projectMetadataDelta.addedMetadataKeys` | Changed project metadata key names (`ssh-keys`, `enable-oslogin`, `serial-port-enable`, `startup-script`) inside `GceProjectAuditMetadata`; inspect `modifiedMetadataKeys` and `deletedMetadataKeys` too. |
| `protoPayload.authorizationInfo` | Checked `compute.projects.setCommonInstanceMetadata` permission. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName` | Project ID, event time, and Admin Activity stream. |

### What to Investigate

1. Confirm completion (`operation.last: true` / `DONE`) and compare caller, project, and timing against approved infrastructure or fleet-management workflows.
2. Fetch current project metadata (`gcloud compute project-info describe`) and Cloud Asset Inventory history to recover the exact added/modified `ssh-keys`, usernames, or `enable-oslogin` values omitted from the audit log.
3. Enumerate which VMs in the project accept project metadata SSH keys (neither OS Login enforced nor `block-project-ssh-keys: TRUE`) and check per-VM overrides via [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/) or OS Login keys via [users.importSshPublicKey](/events/gcp-users-importsshpublickey/).
4. Correlate guest SSH logs and VPC Flow Logs across eligible VMs for logins using the newly added key or username.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts updating project-wide metadata on `fantasticlogs-prod`, adding the `ssh-keys` key. Because Compute Engine omits raw metadata values, neither the public key content nor subsequent VM logins appear in this `RUNNING` start record. Exact `GceProjectAuditMetadata` delta field names and `operationType` remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.project-info.add-metadata invocation-id/90000000000000000000001111101110 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:14:51.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.projects.setCommonInstanceMetadata",
    "authorizationInfo": [
      {
        "permission": "compute.projects.setCommonInstanceMetadata",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod",
          "type": "compute.projects"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod",
    "request": {
      "@type": "type.googleapis.com/compute.projects.setCommonInstanceMetadata"
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000030",
      "name": "operation-1776266091301-62fa30c92e201-ab001110-cd001110",
      "operationType": "setCommonInstanceMetadata",
      "targetId": "555123456789",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/global/operations/operation-1776266091301-62fa30c92e201-ab001110-cd001110",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-15T08:14:51.301-07:00",
      "startTime": "2026-04-15T08:14:51.318-07:00"
    },
    "metadata": {
      "@type": "type.googleapis.com/google.cloud.audit.GceProjectAuditMetadata",
      "projectMetadataDelta": {
        "addedMetadataKeys": [
          "ssh-keys"
        ]
      }
    },
    "resourceLocation": {
      "currentLocations": [
        "global"
      ]
    }
  },
  "insertId": "evt001111101110",
  "resource": {
    "type": "gce_project",
    "labels": {
      "project_id": "fantasticlogs-prod"
    }
  },
  "timestamp": "2026-04-15T15:14:51.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776266091301-62fa30c92e201-ab001110-cd001110",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T15:14:51.821987Z"
}
```

### Sources

- [Compute Engine: Setting Custom Metadata](https://docs.cloud.google.com/compute/docs/metadata/setting-custom-metadata)
- [Compute Engine: Restricting Project SSH Keys](https://docs.cloud.google.com/compute/docs/connect/restrict-ssh-keys)
- [Compute Engine: Set Up OS Login](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [Compute Engine API Long-Running Operations](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
- [MITRE ATT&CK T1059](https://attack.mitre.org/techniques/T1059/)
- [MITRE ATT&CK T1578](https://attack.mitre.org/techniques/T1578/)
