---
title: compute.instances.insert
description: "Creates and starts a new Compute Engine VM instance with optional service account, external IP, and startup metadata."
tactics:
  - defense-impairment
  - impact
  - privilege-escalation
techniques:
  - T1578.002
  - T1496.001
  - T1548.005
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; exact Compute Engine instances.insert protobuf request array names await lab capture."
---

### Event

`v1.compute.instances.insert` creates and boots a new Compute Engine VM instance in a specified zone, attaching disks, network interfaces (optionally with an external `ONE_TO_ONE_NAT` IP), custom metadata (`startup-script`, `ssh-keys`), and a service account (`serviceAccounts[].email`, requiring [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/)).

### Security Context

Unauthorized VM launches are central to three major cloud threat patterns (GCP parity with AWS `ec2:RunInstances`): spinning up GPU/high-CPU fleets for cryptojacking (`T1496.001`), launching unmonitored rogue jump hosts or shadow compute outside EDR/agent coverage (`T1578.002`), and escalating privileges (`T1548.005`) by attaching a privileged service account alongside a `startup-script` that exfiltrates its metadata-server OAuth token at boot. Normal autoscaling and IaC workflows call `instances.insert` constantly, so focus on unusual machine types (`a2-*`, `g2-*`, `n2-highcpu-*`), unexpected regions, external IPs, and non-automation callers.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.instances.insert`. Admin Activity logs are always enabled in `_Required`. **Schema nuance:** Compute Engine Audit Logs often pluralize nested request arrays (`serviceAccounts`, `networkInterfaces`, `disks`, `guestAccelerators`) and omit raw metadata values (`startup-script`/`ssh-keys`) for redaction. Correlate `operation.id` from `first: true` (`RUNNING`) to `last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity launching the new Compute Engine VM. |
| `protoPayload.resourceName`, `protoPayload.request.machineType` | Target zone/VM name and machine type (watch for GPU `a2`/`g2` or oversized CPU shapes indicating cryptojacking). |
| `protoPayload.request.serviceAccounts` | Attached service account email and OAuth scopes (`cloud-platform`) — primary `actAs` escalation check. |
| `protoPayload.request.networkInterfaces` | VPC/subnet and whether `accessConfigs` (`ONE_TO_ONE_NAT`) requests a public IPv4 address. |
| `protoPayload.authorizationInfo` | Checked `compute.instances.create`, `iam.serviceAccounts.actAs`, and `compute.subnetworks.useExternalIp` permissions. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final boot completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/IaC client string, and launch time. |

### What to Investigate

1. Confirm VM creation completed (`operation.last: true` / `DONE`) and compare actor, zone, `machineType`, and `guestAccelerators` against approved deployment pipelines (watch for multi-zone GPU/CPU bursts).
2. Inspect `serviceAccounts[].email` (correlating [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/)) and compare effective IAM roles against the caller's own permissions.
3. Fetch live VM metadata (`gcloud compute instances describe`) to inspect any `startup-script` or `ssh-keys` values omitted from the audit log, and verify Shielded VM / OS Login settings.
4. Check companion [compute.instances.delete](/events/gcp-compute-instances-delete/) events shortly after launch (short-lived token-theft VMs are often deleted minutes after boot to conceal activity).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` launches a high-GPU `g2-standard-8` VM `gpu-worker-09` in `us-central1-a` attached to `phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com` with `cloud-platform` scope and an ephemeral external IP. Operation completion and raw `startup-script` contents are not shown in this `RUNNING` start record. Exact Compute Engine protobuf request field naming remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.instances.create invocation-id/90000000000000000000020000000014 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T09:12:10.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.instances.insert",
    "authorizationInfo": [
      {
        "permission": "compute.instances.create",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/instances/gpu-worker-09",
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
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances/gpu-worker-09",
    "request": {
      "@type": "type.googleapis.com/compute.instances.insert",
      "name": "gpu-worker-09",
      "machineType": "zones/us-central1-a/machineTypes/g2-standard-8",
      "networkInterfaces": [
        {
          "subnetwork": "regions/us-central1/subnetworks/default",
          "accessConfigs": [
            {
              "name": "External NAT",
              "type": "ONE_TO_ONE_NAT"
            }
          ]
        }
      ],
      "serviceAccounts": [
        {
          "email": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
          "scopes": [
            "https://www.googleapis.com/auth/cloud-platform"
          ]
        }
      ]
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000214",
      "name": "operation-1776330730300-62fb2a1c4e214-ab000214-cd000214",
      "operationType": "insert",
      "targetId": "6100000000000000214",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/instances/gpu-worker-09",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/operations/operation-1776330730300-62fb2a1c4e214-ab000214-cd000214",
      "zone": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "insertTime": "2026-04-16T02:12:10.300-07:00",
      "startTime": "2026-04-16T02:12:10.320-07:00"
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1-a"
      ]
    }
  },
  "insertId": "evt020000000014",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": "6100000000000000214"
    }
  },
  "timestamp": "2026-04-16T09:12:10.550000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776330730300-62fb2a1c4e214-ab000214-cd000214",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T09:12:10.750000Z"
}
```

### Sources

- [Compute Engine API: instances.insert](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/insert)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1578.002](https://attack.mitre.org/techniques/T1578/002/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
