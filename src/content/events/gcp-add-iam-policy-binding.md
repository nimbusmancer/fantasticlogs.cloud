---
title: add-iam-policy-binding
description: "Adds a role binding via Resource Manager SetIamPolicy (gcloud add-iam-policy-binding command pattern)."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact SetIamPolicy request/response/serviceData field presence awaits lab capture."
---

### Event

`add-iam-policy-binding` is a `gcloud` CLI command pattern (`gcloud projects|folders|organizations add-iam-policy-binding`), not a Cloud Audit Log `methodName`. Under the hood, `gcloud` reads the existing IAM allow policy, merges the new binding locally, and calls Resource Manager `SetIamPolicy` (`cloudresourcemanager.googleapis.com`) with an `etag` for concurrency control. Resource-level bindings on other services emit service-specific methods such as [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/), [compute.disks.setIamPolicy](/events/gcp-compute-disks-setiampolicy/), or [storage.setIamPermissions](/events/gcp-storage-setiampermissions/).

### Security Context

Unauthorized project-, folder-, or organization-level role bindings establish persistent access or elevate privileges (`T1098.003`). Effective permissions depend on the bound role, resource hierarchy scope, IAM Conditions (policy version `3`), Deny policies, and Organization Policies. Calling `SetIamPolicy` requires existing policy-write authority (`resourcemanager.*.setIamPolicy`); self-assignment alone does not explain how that authority was initially obtained. Routine IaC pipelines and admin onboarding invoke the same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudresourcemanager.googleapis.com` and `protoPayload.methodName: SetIamPolicy` (API version prefixes can vary by Resource Manager API version). Admin Activity logs are enabled by default in the `_Required` log bucket and cannot be disabled, though `_Default` exclusions and external SIEM sinks still affect downstream visibility. Inspect `protoPayload.status` and `serviceData.policyDelta.bindingDeltas` rather than relying on `callerSuppliedUserAgent`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Effective caller identity (and inspect `serviceAccountDelegationInfo` if impersonated). |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Concise `ADD`/`REMOVE` deltas (`action`, `role`, `member`, and `condition` if conditional) applied by the policy write. |
| `protoPayload.resourceName` | Target hierarchy resource (`projects/*`, `folders/*`, or `organizations/*`). |
| `protoPayload.request.policy.bindings`, `protoPayload.response.bindings` | Full submitted and returned IAM allow policies; check for silent removals or overwritten conditions. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked permission (`resourcemanager.projects.setIamPolicy`) and non-empty error status on failure. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and client string; useful context, not proof of intent. |
| `timestamp`, `logName`, `insertId` | Event timeline, Admin Activity stream, and log deduplication identifier. |

### What to Investigate

1. Confirm the outcome (`protoPayload.status` empty/OK) and compare actor, target project/folder/organization, and timing against approved change tickets or Terraform/IaC runs.
2. Inspect `protoPayload.serviceData.policyDelta.bindingDeltas` for high-privilege roles (`roles/owner`, `roles/editor`, `roles/iam.securityAdmin`, `roles/resourcemanager.*Admin`) and external domains, personal `@gmail.com` accounts, or `allUsers`/`allAuthenticatedUsers`.
3. Compare complete before/after policy bindings and `etag` values to catch accidental or malicious removals of existing bindings or IAM Conditions.
4. Pivot on every newly added `member` across Admin Activity and Data Access audit logs (for example, [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/) or [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/)).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` runs `gcloud projects add-iam-policy-binding`, causing Resource Manager `SetIamPolicy` to add `user:draco@fantasticlogs.cloud` to `roles/editor` on `projects/fantasticlogs-prod` while preserving existing bindings. Exact field presence, `updateMask` formatting, and `serviceData` nesting remain unverified against a live lab capture.

```json
{
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.projects.add-iam-policy-binding invocation-id/90000000000000000000000000000001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64)",
      "requestAttributes": {
        "time": "2026-04-15T13:42:11.123456789Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudresourcemanager.googleapis.com",
    "methodName": "SetIamPolicy",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "resourcemanager.projects.setIamPolicy",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod",
    "request": {
      "@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest",
      "resource": "projects/fantasticlogs-prod",
      "policy": {
        "bindings": [
          {
            "role": "roles/owner",
            "members": [
              "user:hermione@fantasticlogs.cloud"
            ]
          },
          {
            "role": "roles/editor",
            "members": [
              "serviceAccount:555123456789-compute@developer.gserviceaccount.com",
              "user:draco@fantasticlogs.cloud"
            ]
          },
          {
            "role": "roles/iam.serviceAccountUser",
            "members": [
              "serviceAccount:occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com"
            ]
          }
        ],
        "etag": "c3ludGhldGljLWJlZm9yZQ=="
      },
      "updateMask": "bindings,etag"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.v1.Policy",
      "bindings": [
        {
          "role": "roles/owner",
          "members": [
            "user:hermione@fantasticlogs.cloud"
          ]
        },
        {
          "role": "roles/editor",
          "members": [
            "serviceAccount:555123456789-compute@developer.gserviceaccount.com",
            "user:draco@fantasticlogs.cloud"
          ]
        },
        {
          "role": "roles/iam.serviceAccountUser",
          "members": [
            "serviceAccount:occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com"
          ]
        }
      ],
      "etag": "c3ludGhldGljLWFmdGVy"
    },
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "bindingDeltas": [
          {
            "action": "ADD",
            "role": "roles/editor",
            "member": "user:draco@fantasticlogs.cloud"
          }
        ]
      }
    }
  },
  "insertId": "evt0000000001",
  "resource": {
    "type": "project",
    "labels": {
      "project_id": "fantasticlogs-prod"
    }
  },
  "timestamp": "2026-04-15T13:42:11.123456789Z",
  "severity": "NOTICE",
  "receiveTimestamp": "2026-04-15T13:42:11.234567890Z"
}
```

### Sources

- [Resource Manager API: projects.setIamPolicy](https://docs.cloud.google.com/resource-manager/reference/rest/v1/projects/setIamPolicy)
- [Resource Manager Audit Logging](https://docs.cloud.google.com/resource-manager/docs/audit-logging)
- [Review IAM Policy Change History](https://docs.cloud.google.com/iam/docs/review-iam-policy-history)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
