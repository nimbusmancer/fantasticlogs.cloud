---
title: EnableServiceAccount
description: "Re-enables a previously disabled Google Cloud service account."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact EnableServiceAccount audit fields await lab capture."
---

### Event

`google.iam.admin.v1.EnableServiceAccount` re-enables a disabled service account so its existing active credentials, workload attachments, and impersonation paths can authenticate again. Enabling a disabled service account is distinct from undeleting a deleted service account (`UndeleteServiceAccount`, available for up to 30 days).

### Security Context

Re-enabling a previously quarantined, decommissioned, or dormant service account can re-open persistent access or dormant high-privilege bindings (`T1098`) — especially if an incident responder disabled the account during containment without deleting its keys or revoking IAM roles. Enabling the account does not recreate deleted keys or restore revoked IAM bindings; independently disabled or expired keys remain unusable.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.EnableServiceAccount`. Admin Activity logs are always enabled in `_Required`. Check `protoPayload.status` for failures and resolve the target identity using `resource.labels.email_id` and `resource.labels.unique_id`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity re-enabling the service account. |
| `protoPayload.request.name`, `resource.labels.email_id` | Target service account email being re-enabled. |
| `protoPayload.resourceName`, `resource.labels.unique_id` | Immutable numeric unique ID of the service account. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.enable` permission and any error status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and determine why and when the service account was originally disabled (`DisableServiceAccount`) — reactivating an account disabled during an active incident is high-severity.
2. Inventory active user-managed keys, impersonation policies ([google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/)), attached VMs ([compute.instances.setServiceAccount](/events/gcp-compute-instances-setserviceaccount/)), and project/folder/org IAM roles held by this service account.
3. Check immediately following `timestamp` for [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), [google.iam.admin.v1.UploadServiceAccountKey](/events/gcp-google-iam-admin-v1-uploadserviceaccountkey/), or [generateAccessToken](/events/gcp-generateaccesstoken/) calls targeting the reactivated account.
4. Pivot on `resource.labels.email_id` as `protoPayload.authenticationInfo.principalEmail` across Admin Activity and Data Access logs to see what actions the account took after reactivation.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` re-enables `phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com`. Its earlier disablement reason, active keys, IAM bindings, and subsequent API activity are not shown. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.enable invocation-id/90000000000000000000001111110000 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T15:41:33.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.EnableServiceAccount",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000010",
        "permission": "iam.serviceAccounts.enable",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/-/serviceAccounts/100000000000000000010",
          "type": "iam.googleapis.com/ServiceAccount"
        }
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000010",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.EnableServiceAccountRequest",
      "name": "projects/fantasticlogs-prod/serviceAccounts/phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt001111110000",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000010"
    }
  },
  "timestamp": "2026-04-15T15:41:33.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T15:41:33.821987Z"
}
```

### Sources

- [IAM: Disabling and Enabling Service Accounts](https://docs.cloud.google.com/iam/docs/service-accounts-disable-enable)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
