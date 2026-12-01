---
title: compute.instances.setMetadata
description: "Replaces instance-level metadata on a Compute Engine VM (including SSH keys, OS Login flags, and startup scripts)."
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
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; GceInstanceAuditMetadata delta field presence awaits lab capture."
---

### Event

`v1.compute.instances.setMetadata` replaces the instance-level metadata collection on a Compute Engine VM (protected by a `fingerprint` for concurrency control). Metadata keys control high-impact guest behavior including `ssh-keys` (metadata-based SSH authorization), `enable-oslogin` (which can disable OS Login if not enforced via Organization Policy), `serial-port-enable`, and `startup-script` / `shutdown-script`.

### Security Context

Injecting an unauthorized public key into instance `ssh-keys` establishes SSH persistence and typically grants `google-sudoers` root privileges on standard Google Linux images (`T1098.004`), setting `startup-script` or `shutdown-script` executes arbitrary root commands on reboot (`T1059`), and modifying VM metadata flags such as `enable-oslogin: FALSE` or `serial-port-enable: TRUE` weakens compute access controls (`T1578`). When OS Login is enforced on the VM or project, metadata `ssh-keys` are ignored. A metadata update alone does not prove SSH network reachability or successful guest login.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.instances.setMetadata`. Admin Activity logs are always enabled in `_Required`. **Redaction nuance:** Compute Engine strips raw metadata values from `protoPayload.request` to avoid logging secrets and instead records changed key names inside `protoPayload.metadata.instanceMetadataDelta` (`addedMetadataKeys`, `modifiedMetadataKeys`, `deletedMetadataKeys`). Correlate `operation.id` to `operation.last: true` (`DONE`) and inspect live VM metadata or Cloud Asset Inventory to recover the actual value.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the VM's instance metadata. |
| `protoPayload.resourceName` | Target VM path (`projects/{project}/zones/{zone}/instances/{instance}`). |
| `protoPayload.metadata.instanceMetadataDelta.addedMetadataKeys` | Metadata key names added (`ssh-keys`, `startup-script`, `enable-oslogin`, `serial-port-enable`); also check `modifiedMetadataKeys` and `deletedMetadataKeys`. |
| `protoPayload.authorizationInfo` | Checked `compute.instances.setMetadata` permission. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | LRO correlation ID and lifecycle state (`RUNNING` is not final completion). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.instance_id`, `resource.labels.zone`, `timestamp`, `logName` | Numeric VM ID, zone, event time, and Admin Activity stream. |

### What to Investigate

1. Confirm completion (`operation.last: true` / `DONE`) and compare caller, VM, and timing with approved administration or automation workflows.
2. Inspect `instanceMetadataDelta` (`addedMetadataKeys`, `modifiedMetadataKeys`, `deletedMetadataKeys`) and fetch the current VM metadata / Cloud Asset Inventory diff to see exact added SSH keys, usernames, or `startup-script` payloads.
3. Verify whether OS Login is enforced via `constraints/compute.requireOsLogin` (if OS Login is enabled, check [users.importSshPublicKey](/events/gcp-users-importsshpublickey/) instead) and check project-wide metadata changes via [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/).
4. Correlate guest `sshd` / serial-console logs ([google.ssh-serialport.v1.connect](/events/gcp-google-ssh-serialport-v1-connect/)) and VPC Flow Logs for follow-on connections to the VM.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates metadata on `demiguise-infer-001`, adding the `ssh-keys` metadata key. Because Compute Engine omits raw metadata values from the audit log, neither the SSH public key string nor a subsequent SSH login is visible in this `RUNNING` start record. Exact `GceInstanceAuditMetadata` delta fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.instances.add-metadata invocation-id/90000000000000000000000000000011 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:03:48.448112233Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.instances.setMetadata",
    "authorizationInfo": [
      {
        "permission": "compute.instances.setMetadata",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001",
          "type": "compute.instances"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001",
    "request": {
      "@type": "type.googleapis.com/compute.instances.setMetadata"
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "id": "8200000000000000023",
      "name": "operation-1776265428501-62fa20a8c0011-ab000011-cd000011",
      "operationType": "setMetadata",
      "targetId": "6100000000000000011",
      "targetLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a/operations/operation-1776265428501-62fa20a8c0011-ab000011-cd000011",
      "user": "draco@fantasticlogs.cloud",
      "status": "RUNNING",
      "progress": 0,
      "zone": "https://www.googleapis.com/compute/v1/projects/fantasticlogs-prod/zones/us-central1-a",
      "insertTime": "2026-04-15T08:03:48.501-07:00",
      "startTime": "2026-04-15T08:03:48.519-07:00"
    },
    "metadata": {
      "@type": "type.googleapis.com/google.cloud.audit.GceInstanceAuditMetadata",
      "instanceMetadataDelta": {
        "addedMetadataKeys": [
          "ssh-keys"
        ]
      }
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1-a"
      ]
    }
  },
  "insertId": "evt0000000011",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "instance_id": "6100000000000000011",
      "zone": "us-central1-a"
    }
  },
  "timestamp": "2026-04-15T15:03:48.600000000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776265428501-62fa20a8c0011-ab000011-cd000011",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T15:03:48.778899001Z"
}
```

### Sources

- [Compute Engine: Setting Custom Metadata](https://docs.cloud.google.com/compute/docs/metadata/setting-custom-metadata)
- [Compute Engine: Set Up OS Login](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [Compute Engine API Long-Running Operations](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
- [MITRE ATT&CK T1059](https://attack.mitre.org/techniques/T1059/)
- [MITRE ATT&CK T1578](https://attack.mitre.org/techniques/T1578/)
