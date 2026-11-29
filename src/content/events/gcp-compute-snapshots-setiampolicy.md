---
title: compute.snapshots.setIamPolicy
description: "Replaces the IAM allow policy on a Compute Engine disk snapshot, enabling cross-project sharing."
tactics:
  - exfiltration
  - persistence
  - privilege-escalation
techniques:
  - T1537
  - T1098.003
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact snapshots.setIamPolicy policy/serviceData wrapping awaits lab capture."
---

### Event

`v1.compute.snapshots.setIamPolicy` modifies the resource-level IAM allow policy attached to a Compute Engine disk snapshot (subject to `etag` concurrency control). Granting `roles/compute.storageAdmin` (or `compute.snapshots.useReadOnly`) on a snapshot to an external Google account, service account, or `allAuthenticatedUsers` allows that external principal to restore the snapshot as a persistent disk inside their own GCP project.

### Security Context

Sharing a newly created disk snapshot with an attacker-controlled external GCP account is GCP's primary disk-level cloud exfiltration technique (`T1537`, `T1098.003`, direct parity with AWS `ec2:ModifySnapshotAttribute`), bypassing guest EDR and VPC Flow Logs entirely. Effective cross-project restoration can still be blocked by Cloud KMS CMEK permissions, VPC Service Controls, or `constraints/iam.allowedPolicyMemberDomains`.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.snapshots.setIamPolicy` (also monitor `v1.compute.images.setIamPolicy` and [compute.disks.setIamPolicy](/events/gcp-compute-disks-setiampolicy/)). Admin Activity logs are always enabled in `_Required`. Inspect `protoPayload.serviceData.policyDelta.bindingDeltas` alongside submitted/returned `bindings`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity sharing the persistent disk snapshot. |
| `protoPayload.resourceName`, `resource.labels.snapshot_id` | Target snapshot path and numeric snapshot ID. |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Added/removed bindings (`action`, `role`, `member` — high alert for external service accounts, `@gmail.com`, or `allAuthenticatedUsers`). |
| `protoPayload.request.policy.bindings`, `protoPayload.response.bindings` | Full submitted and returned snapshot IAM policies. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `compute.snapshots.setIamPolicy` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/API client string, and event time. |

### What to Investigate

1. Confirm the policy update succeeded and check `bindingDeltas` for external domains, external GCP projects' service accounts, or public principals (`allAuthenticatedUsers`).
2. Trace the snapshot back to its source disk and VM via the preceding [compute.snapshots.insert](/events/gcp-compute-snapshots-insert/) event to determine what sensitive data or credentials resided on that disk.
3. Verify whether the snapshot was encrypted with a CMEK KMS key (and check KMS `Decrypt` / IAM logs if so) and whether `constraints/iam.allowedPolicyMemberDomains` or VPC Service Controls applied.
4. Watch for follow-on cleanup via [compute.snapshots.delete](/events/gcp-compute-snapshots-delete/) or another `snapshots.setIamPolicy` removing the external binding after the attacker restores the disk in their external project.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` grants `roles/compute.storageAdmin` on snapshot `phoenix-disk-snap-temp` to external service account `attacker@draco-external-666.iam.gserviceaccount.com`. Cross-project disk restoration in the external project is not visible in the source project's audit logs. Exact `snapshots.setIamPolicy` request wrapper (`globalSetPolicyRequest` vs. `policy`) remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.snapshots.add-iam-policy-binding invocation-id/90000000000000000000020000000021 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T10:19:05.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.snapshots.setIamPolicy",
    "authorizationInfo": [
      {
        "permission": "compute.snapshots.setIamPolicy",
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
      "@type": "type.googleapis.com/compute.snapshots.setIamPolicy",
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
        "etag": "c25hcC1iZWZvcmU="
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
      "etag": "c25hcC1hZnRlcg=="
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
        "global"
      ]
    }
  },
  "insertId": "evt020000000021",
  "resource": {
    "type": "gce_snapshot",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "snapshot_id": "6100000000000000220"
    }
  },
  "timestamp": "2026-04-16T10:19:05.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:19:05.610000Z"
}
```

### Sources

- [Compute Engine API: snapshots.setIamPolicy](https://docs.cloud.google.com/compute/docs/reference/rest/v1/snapshots/setIamPolicy)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
