---
title: iam.roles.update
description: "Modifies an existing custom IAM role's includedPermissions or lifecycle stage."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact UpdateRole audit fields await lab capture."
---

### Event

`google.iam.admin.v1.UpdateRole` patches an existing project- or organization-level custom IAM role (controlled by `updateMask` and `etag` concurrency). Modifying `includedPermissions` automatically changes effective permissions for **every principal currently bound to that custom role** across its scope, without emitting any Resource Manager `SetIamPolicy` event.

### Security Context

Adding high-impact permissions (such as `resourcemanager.projects.setIamPolicy`, `iam.serviceAccountKeys.create`, `iam.serviceAccounts.getAccessToken`, or `iam.serviceAccounts.actAs`) to a custom role already bound to the caller — or to a widely shared automation role — is a classic GCP privilege-escalation and stealth persistence path (`T1098.003`, mirroring AWS `iam:CreatePolicyVersion`). Effective impact depends on who holds bindings to the custom role, IAM Conditions, and Deny policies.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.UpdateRole`. Admin Activity logs are always enabled in `_Required`. Because `UpdateRole` logs the **new** full `includedPermissions` list rather than a diff, compare it against the prior role version from Cloud Asset Inventory, IaC, or an earlier [CreateRole](/events/gcp-createrole/) / `UpdateRole` record.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the custom IAM role. |
| `protoPayload.resourceName` | Target custom role (`projects/{project}/roles/{role}` or `organizations/{org}/roles/{role}`). |
| `protoPayload.request.role.includedPermissions`, `protoPayload.response.includedPermissions` | Updated permission set; inspect for newly added escalation primitives (`setIamPolicy`, `actAs`, `getAccessToken`, `serviceAccountKeys.create`, `logging.*`). |
| `protoPayload.request.updateMask`, `protoPayload.response.etag` | Modified role fields (`includedPermissions`, `stage`) and new concurrency etag. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.roles.update` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and diff `includedPermissions` against the prior custom-role definition to identify every newly added permission.
2. Query Cloud Asset Inventory / IAM Policy Analyzer to list **every user, group, and service account** currently bound to `protoPayload.resourceName` — especially checking whether `principalEmail` itself holds the role (self-escalation).
3. Search after `timestamp` for immediate use of the newly added permissions (such as [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), or [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/)).
4. Review prior [CreateRole](/events/gcp-createrole/) or `UpdateRole` history for the same custom role to determine whether the role was recently staged.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates custom role `projects/fantasticlogs-prod/roles/pipeline_break_glass` with `updateMask: "includedPermissions"` to include `resourcemanager.projects.setIamPolicy`. Neither the previous permission list, current role bindings, nor subsequent policy writes appear in this record alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.roles.update invocation-id/90000000000000000000001111111000 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:38:11.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.UpdateRole",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
        "permission": "iam.roles.update",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
          "type": "iam.googleapis.com/Role"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.UpdateRoleRequest",
      "name": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
      "role": {
        "name": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
        "title": "Pipeline break-glass",
        "description": "Emergency access for OCCAMY pipeline maintenance",
        "includedPermissions": [
          "iam.roles.update",
          "iam.serviceAccounts.actAs",
          "iam.serviceAccountKeys.create",
          "logging.logs.delete",
          "logging.exclusions.create",
          "compute.instances.setMetadata",
          "resourcemanager.projects.setIamPolicy"
        ],
        "stage": "GA",
        "etag": "QndTQU1QTEVldGFnMTExMT0="
      },
      "updateMask": "includedPermissions"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.admin.v1.Role",
      "name": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
      "title": "Pipeline break-glass",
      "description": "Emergency access for OCCAMY pipeline maintenance",
      "includedPermissions": [
        "iam.roles.update",
        "iam.serviceAccounts.actAs",
        "iam.serviceAccountKeys.create",
        "logging.logs.delete",
        "logging.exclusions.create",
        "compute.instances.setMetadata",
        "resourcemanager.projects.setIamPolicy"
      ],
      "stage": "GA",
      "etag": "QndTQU1QTEVldGFnMTEwMDA9"
    }
  },
  "insertId": "evt001111111000",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "iam.googleapis.com",
      "method": "google.iam.admin.v1.UpdateRole"
    }
  },
  "timestamp": "2026-04-15T15:38:11.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:38:11.821987Z"
}
```

### Sources

- [IAM API: projects.roles.patch](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.roles/patch)
- [IAM: Creating and Managing Custom Roles](https://docs.cloud.google.com/iam/docs/creating-custom-roles)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
