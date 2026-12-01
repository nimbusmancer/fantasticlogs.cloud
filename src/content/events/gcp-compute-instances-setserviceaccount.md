---
title: compute.instances.setServiceAccount
description: "Changes the attached service account and OAuth access scopes on a stopped Compute Engine VM."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact setServiceAccount authorizationInfo and request fields await lab capture."
---

### Event

`v1.compute.instances.setServiceAccount` changes the service account and OAuth access scopes attached to a stopped Compute Engine VM. The caller must hold both `compute.instances.setServiceAccount` on the VM and [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/) on the target service account (GCP's direct equivalent of AWS `iam:PassRole` on an EC2 instance profile).

### Security Context

Attaching a higher-privileged service account to an attacker-controlled VM (especially with the broad `https://www.googleapis.com/auth/cloud-platform` OAuth scope) passes an existing cloud identity onto a compute resource via `actAs` (`T1548.005`, cross-cloud parity with AWS `AssociateIamInstanceProfile` / `ReplaceIamInstanceProfileAssociation` and Azure `userAssignedIdentities/assign/action`), allowing code on the VM to pull OAuth access tokens from the GCE metadata server (`169.254.169.254`). Compare actual effective IAM roles before assuming privilege increased: `cloud-platform` removes OAuth scope restrictions but grants no IAM permissions by itself, and workload control plus subsequent API usage require separate evidence.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.instances.setServiceAccount`. Admin Activity logs are always enabled in `_Required`. Because changing a VM's service account is an LRO requiring a stopped VM, correlate `operation.id` to `operation.last: true` (`DONE`) alongside nearby `instances.stop` and `instances.start` events.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity reassigning the VM's attached service account. |
| `protoPayload.resourceName` | Target VM path (`projects/{project}/zones/{zone}/instances/{instance}`). |
| `protoPayload.request.email` | Newly attached target service account email. |
| `protoPayload.request.scopes` | Requested OAuth access scopes (`cloud-platform` allows all IAM-authorized Google Cloud APIs). |
| `protoPayload.authorizationInfo` | Checked `compute.instances.setServiceAccount` and `iam.serviceAccounts.actAs` permissions (showing the target service account resource). |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.instance_id`, `resource.labels.zone`, `timestamp`, `logName` | Numeric VM ID, zone, event time, and Admin Activity stream. |

### What to Investigate

1. Confirm completion (`operation.last: true` / `DONE`) and match actor, target VM, target service account, and timing against approved infrastructure changes.
2. Compare the previous and new service accounts' effective IAM roles across projects, folders, and organizations, and review why the caller holds [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/) on the target service account.
3. Check surrounding `compute.instances.stop`, [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/) (e.g., `startup-script` or `ssh-keys`), and `compute.instances.start` events on the same VM.
4. Pivot on `protoPayload.request.email` as `authenticationInfo.principalEmail` in subsequent Admin Activity and Data Access logs after the VM restarts.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` requests attaching `phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com` with `cloud-platform` scope to stopped VM `niffler-sandbox-vm-01`. Neither the prior service account, effective IAM roles, operation completion, VM restart, nor subsequent token use is shown in this `RUNNING` start record. Exact `authorizationInfo` and request serialization remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.instances.set-service-account invocation-id/90000000000000000000001111101101 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T14:48:27.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.instances.setServiceAccount",
    "authorizationInfo": [
      {
        "permission": "compute.instances.setServiceAccount",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/instances/niffler-sandbox-vm-01",
          "type": "compute.instances"
        }
      },
      {
        "permission": "iam.serviceAccounts.actAs",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/-/serviceAccounts/phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
          "type": "iam.googleapis.com/ServiceAccount"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances/niffler-sandbox-vm-01",
    "request": {
      "@type": "type.googleapis.com/compute.instances.setServiceAccount",
      "email": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
      "scopes": [
        "https://www.googleapis.com/auth/cloud-platform"
      ]
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000024",
      "name": "operation-1776264507301-62fa2ad07a201-ab001101-cd001101",
      "operationType": "setServiceAccount",
      "targetId": "6100000000000000012",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/instances/niffler-sandbox-vm-01",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/operations/operation-1776264507301-62fa2ad07a201-ab001101-cd001101",
      "zone": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-15T07:48:27.301-07:00",
      "startTime": "2026-04-15T07:48:27.318-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1-a"
      ]
    }
  },
  "insertId": "evt001111101101",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": "6100000000000000012"
    }
  },
  "timestamp": "2026-04-15T14:48:27.550000000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776264507301-62fa2ad07a201-ab001101-cd001101",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T14:48:27.567890123Z"
}
```

### Sources

- [Compute Engine: Change Attached Service Account](https://docs.cloud.google.com/compute/docs/instances/change-service-account)
- [Compute Engine Service Accounts Overview](https://docs.cloud.google.com/compute/docs/access/service-accounts)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [Compute Engine API Long-Running Operations](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
