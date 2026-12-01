---
title: compute.disks.setIamPolicy
description: "Replaces the IAM allow policy on a Compute Engine persistent disk."
tactics:
  - exfiltration
techniques:
  - T1537
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact Compute Engine disks.setIamPolicy request/serviceData nesting awaits lab capture."
---

### Event

`v1.compute.disks.setIamPolicy` replaces the resource-level IAM allow policy on a specific Compute Engine persistent disk (subject to `etag` concurrency control). A disk-level binding such as `roles/compute.storageAdmin` grants disk-scoped actions (such as creating snapshots or images from that disk), while creating resources in another project still requires permissions in that destination project.

### Security Context

Unauthorized disk-level IAM grants expose sensitive persistent disks to an external GCP project (`T1537`, aligning with `compute.snapshots.setIamPolicy` and AWS snapshot sharing), often as a quieter cross-project staging step than modifying project-level IAM via [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/). An external principal granted disk read/snapshot permissions can snapshot or image the disk into another project if not blocked by VPC Service Controls, CMEK key permissions, or Organization Policies. The policy change alone does not prove snapshot creation or data transfer occurred.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.disks.setIamPolicy` (API version prefix may be `beta` or `v1`). Admin Activity logs are enabled by default in `_Required`. Check `protoPayload.status` and compare `serviceData.policyDelta.bindingDeltas` with full policy bindings.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the persistent disk's IAM policy. |
| `protoPayload.resourceName` | Target disk path (`projects/{project}/zones/{zone}/disks/{disk}`). |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Added or removed disk IAM bindings (`action`, `role`, `member`). |
| `protoPayload.request.policy.bindings`, `protoPayload.response.bindings` | Full submitted and returned disk policy bindings. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `compute.disks.setIamPolicy` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.disk_id`, `resource.labels.zone`, `timestamp`, `logName` | Numeric disk ID, zone, event time, and Admin Activity stream. |

### What to Investigate

1. Confirm the outcome and verify caller, target disk, and timing against approved backup, disaster-recovery, or image-sharing workflows.
2. Inspect `bindingDeltas` for external service accounts, unfamiliar users, or broad storage roles (`roles/compute.storageAdmin`, `roles/compute.admin`, `roles/owner`).
3. Check whether the disk is encrypted with a Cloud KMS CMEK key (which also restricts unauthorized cross-project copies) and whether `constraints/iam.allowedPolicyMemberDomains` applies.
4. Search Compute Engine Admin Activity logs for follow-up [compute.snapshots.insert](/events/gcp-compute-snapshots-insert/), `compute.images.insert`, or `compute.instances.attachDisk` calls referencing this disk before concluding data exfiltration.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` grants `roles/compute.storageAdmin` on `phoenix-backup-disk-001` to an external service account `attacker@draco-external-666.iam.gserviceaccount.com`. No snapshot, image creation, or data read is shown. Exact Compute Engine `disks.setIamPolicy` request wrapper (`policy` vs. `zoneSetPolicyRequest`) and `serviceData` nesting remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.disks.add-iam-policy-binding invocation-id/90000000000000000000001111101010 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:18:55.778899100Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.disks.setIamPolicy",
    "authorizationInfo": [
      {
        "permission": "compute.disks.setIamPolicy",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/disks/phoenix-backup-disk-001",
          "type": "compute.disks"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/disks/phoenix-backup-disk-001",
    "request": {
      "@type": "type.googleapis.com/compute.disks.setIamPolicy",
      "policy": {
        "version": 1,
        "bindings": [
          {
            "role": "roles/compute.storageAdmin",
            "members": [
              "serviceAccount:attacker@draco-external-666.iam.gserviceaccount.com"
            ]
          }
        ],
        "etag": "ZGlzay1iZWZvcmU="
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.v1.Policy",
      "version": 1,
      "bindings": [
        {
          "role": "roles/compute.storageAdmin",
          "members": [
            "serviceAccount:attacker@draco-external-666.iam.gserviceaccount.com"
          ]
        }
      ],
      "etag": "ZGlzay1hZnRlcg=="
    },
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "bindingDeltas": [
          {
            "action": "ADD",
            "role": "roles/compute.storageAdmin",
            "member": "serviceAccount:attacker@draco-external-666.iam.gserviceaccount.com"
          }
        ]
      }
    },
    "resourceLocation": {
      "currentLocations": [
        "us-central1-a"
      ]
    }
  },
  "insertId": "evt001111101010",
  "resource": {
    "type": "gce_disk",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "disk_id": "610000000001111010"
    }
  },
  "timestamp": "2026-04-15T17:18:55.900000000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T17:18:56.001122334Z"
}
```

### Sources

- [Compute Engine API: disks.setIamPolicy](https://docs.cloud.google.com/compute/docs/reference/rest/v1/disks/setIamPolicy)
- [Compute Engine IAM Roles and Permissions](https://docs.cloud.google.com/compute/docs/access/iam)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
