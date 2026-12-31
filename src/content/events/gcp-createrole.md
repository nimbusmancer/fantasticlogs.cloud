---
title: CreateRole
description: "Creates a custom IAM role definition at the project or organization level."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Audit Logging & Monitored Resource docs; MITRE ATT&CK v19.1). Sample is synthetic; exact CreateRole audit fields await lab capture."
---

### Event

`google.iam.admin.v1.CreateRole` defines a new custom IAM role at project or organization scope with an explicit `includedPermissions` list. Creating the custom role definition does **not** bind it to any principal; a subsequent policy write (such as Resource Manager `SetIamPolicy` / [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)) is required before any identity receives those permissions.

### Security Context

Creating a custom role bundling sensitive permissions (such as `iam.roles.update`, `iam.serviceAccounts.actAs`, `iam.serviceAccountKeys.create`, or `logging.logs.delete`) can stage stealthy privilege escalation or persistence (`T1098.003`) without invoking easily monitored predefined roles like `roles/owner`. However, creation alone grants zero effective access until bound, and security/platform teams routinely author least-privilege custom roles.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`, `resource.type: iam_role`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.CreateRole`. Admin Activity logs are always enabled in `_Required`. Check `protoPayload.status` for failures and inspect `protoPayload.request.parent` (and `resource.labels.role_name`) to see whether the role was created at project or organization scope (organization-scoped logs land in the organization's audit log stream).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity creating the custom IAM role. |
| `protoPayload.resourceName`, `protoPayload.request.parent`, `protoPayload.request.roleId` | Created custom role resource name and project/organization parent scope. |
| `protoPayload.request.role.includedPermissions`, `protoPayload.response.includedPermissions` | Exact IAM permissions bundled into the custom role; primary triage signal. |
| `protoPayload.request.role.title`, `protoPayload.request.role.stage` | Role display title and launch stage (`ALPHA`, `BETA`, `GA`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.roles.create` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and compare creator, scope (`projects/*` vs. `organizations/*`), and timing against approved IAM/IaC changes.
2. Audit `includedPermissions` for privilege-escalation primitives (`iam.roles.update`, `iam.serviceAccounts.actAs`, `iam.serviceAccounts.getAccessToken`, `iam.serviceAccountKeys.create`, `resourcemanager.*.setIamPolicy`) and logging-impairment permissions (`logging.logs.delete`, `logging.exclusions.create`, `logging.sinks.delete`).
3. Search immediately after `timestamp` for `SetIamPolicy` ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)) or [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/) binding the new role to a principal, or follow-on [iam.roles.update](/events/gcp-iam-roles-update/) permission expansions.
4. Assess effective access only after verifying active bindings, IAM Conditions, Deny policies, and actual API use by bound principals.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates project custom role `pipeline_break_glass` bundling IAM escalation, key-creation, logging-deletion, and VM-metadata permissions. No IAM policy binding or subsequent API use is shown in this event alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.roles.create invocation-id/90000000000000000000001111101111 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:32:08.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.CreateRole",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "iam.roles.create",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/fantasticlogs-prod",
          "type": "iam.googleapis.com/Project"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/roles/pipeline_break_glass",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.CreateRoleRequest",
      "parent": "projects/fantasticlogs-prod",
      "roleId": "pipeline_break_glass",
      "role": {
        "title": "Pipeline break-glass",
        "description": "Emergency access for OCCAMY pipeline maintenance",
        "includedPermissions": [
          "iam.roles.update",
          "iam.serviceAccounts.actAs",
          "iam.serviceAccountKeys.create",
          "logging.logs.delete",
          "logging.exclusions.create",
          "compute.instances.setMetadata"
        ],
        "stage": "GA"
      }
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
        "compute.instances.setMetadata"
      ],
      "stage": "GA",
      "etag": "QndTQU1QTEVldGFnMTExMT0="
    }
  },
  "insertId": "evt001111101111",
  "resource": {
    "type": "iam_role",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "role_name": "projects/fantasticlogs-prod/roles/pipeline_break_glass"
    }
  },
  "timestamp": "2026-04-15T15:32:08.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:32:08.821987Z"
}
```

### Sources

- [IAM: Creating and Managing Custom Roles](https://docs.cloud.google.com/iam/docs/creating-custom-roles)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
