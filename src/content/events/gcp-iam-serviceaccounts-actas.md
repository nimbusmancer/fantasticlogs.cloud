---
title: iam.serviceAccounts.actAs
description: "Records an IAM authorization check allowing a caller to attach a service account to a GCP resource."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; CanActAsServiceAccountRequest field formatting awaits lab capture."
---

### Event

`iam.serviceAccounts.actAs` is the IAM permission governing whether a principal can attach a service account to a GCP compute or managed resource (such as a Compute Engine VM, Cloud Run service, Cloud Function, Cloud Build trigger, or GKE node pool — GCP's direct equivalent of AWS `iam:PassRole`). Depending on the calling service, GCP records this either as a standalone Admin Activity entry (`serviceName: iam.googleapis.com`, `methodName: iam.serviceAccounts.actAs`, `CanActAsServiceAccountRequest`) and/or inside `protoPayload.authorizationInfo[].permission` on the downstream workload API call (such as [compute.instances.setServiceAccount](/events/gcp-compute-instances-setserviceaccount/)).

### Security Context

Abusing `actAs` alongside resource-deployment permissions (for example `cloudfunctions.functions.create`, `run.services.create`, or `compute.instances.insert`) lets an attacker deploy code running as a higher-privileged service account and pull its OAuth tokens from the metadata server (`T1548.005`). Holding `actAs` alone does not permit direct `GenerateAccessToken` calls or prove workload deployment succeeded; correlate the companion resource-creation/update event and subsequent runtime API activity.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: iam.serviceAccounts.actAs` (logged in the service account's project). Admin Activity logs are always enabled in `_Required`. Because some services also record `iam.serviceAccounts.actAs` inside their own audit entries' `authorizationInfo` array, hunt both `protoPayload.methodName="iam.serviceAccounts.actAs"` and `protoPayload.authorizationInfo.permission="iam.serviceAccounts.actAs"`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity attempting to attach or act as the target service account. |
| `protoPayload.resourceName`, `protoPayload.request.name` | Target service account being attached to a workload. |
| `protoPayload.response.success` | Whether the `CanActAsServiceAccount` authorization check succeeded (`true` vs. `false`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.actAs` permission (`ADMIN_WRITE`) and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API context (e.g., `gcloud.functions.deploy`, `gcloud.run.deploy`, Terraform). |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm `protoPayload.response.success: true` and correlate immediately surrounding timestamps across Compute Engine, Cloud Functions, Cloud Run, Cloud Build, and Dataflow Admin Activity logs to identify **which resource** the service account was attached to.
2. Compare the caller's permissions with the target service account's effective IAM roles — attaching an overly privileged service account (such as the default Compute Engine or App Engine service account with `roles/editor`) is a classic escalation path.
3. Verify why the caller holds `roles/iam.serviceAccountUser` on the target service account (check recent [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/) or [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/) changes).
4. Pivot on `protoPayload.request.name` as `authenticationInfo.principalEmail` in subsequent Admin Activity and Data Access logs to see what actions the attached workload performed.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` passes an `iam.serviceAccounts.actAs` (`CanActAsServiceAccountRequest`) check targeting `phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com` during a `gcloud.functions.deploy` workflow. Neither the deployed Cloud Function code, deployment completion, nor subsequent runtime API usage is shown in this check alone. Exact `CanActAsServiceAccountRequest` protobuf type path and field formatting remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.functions.deploy invocation-id/90000000000000000000001111111011 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T16:51:08.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "iam.serviceAccounts.actAs",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
        "permission": "iam.serviceAccounts.actAs",
        "granted": true,
        "permissionType": "ADMIN_WRITE"
      }
    ],
    "resourceName": "projects/-/serviceAccounts/phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
    "request": {
      "@type": "type.googleapis.com/CanActAsServiceAccountRequest",
      "name": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_number": "555123456789"
    },
    "response": {
      "@type": "type.googleapis.com/CanActAsServiceAccountResponse",
      "success": true
    }
  },
  "insertId": "evt001111111011",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "iam.serviceAccounts.actAs",
      "service": "iam.googleapis.com"
    }
  },
  "timestamp": "2026-04-15T16:51:08.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T16:51:08.821987Z"
}
```

### Sources

- [IAM Audit Logging Examples: Service Accounts](https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts)
- [Managing Access to Service Accounts](https://docs.cloud.google.com/iam/docs/service-account-permissions)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
