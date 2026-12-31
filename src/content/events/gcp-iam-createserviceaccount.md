---
title: google.iam.admin.v1.CreateServiceAccount
description: "Creates a new user-managed service account identity inside a Google Cloud project."
tactics:
  - persistence
techniques:
  - T1136.003
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Audit Logging Service Accounts examples; MITRE ATT&CK v19.1). Sample is synthetic; preserves documented snake_case Struct serialization for CreateServiceAccount fields."
---

### Event

`google.iam.admin.v1.CreateServiceAccount` provisions a new user-managed service account (`{accountId}@{project}.iam.gserviceaccount.com`) with a unique numeric `uniqueId`. Creating a service account grants **zero** IAM permissions and generates **no** keys by itself; follow-on IAM policy bindings, key creation, or impersonation grants are needed before the identity can access resources.

### Security Context

Creating a covert service account disguised with an infrastructure-like name (`monitoring-sync`, `backup-helper`) is a foundational cloud persistence step (`T1136.003`, GCP parity with AWS `iam:CreateUser` and Azure `Add Service Principal` / `Add Application`), typically followed immediately by [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/) and [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/) or [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/). Terraform and workload deployments create service accounts routinely, so correlate creation with subsequent role grants and key creation.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.CreateServiceAccount`. Admin Activity logs are always enabled in `_Required`. Capture `protoPayload.response.email` and snake_case `protoPayload.response.unique_id` for downstream hunting.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity creating the new service account. |
| `protoPayload.request.account_id`, `protoPayload.response.email` | Snake_case requested `account_id` and full email address of the newly created service account. |
| `protoPayload.response.unique_id`, `protoPayload.resourceName` | Immutable numeric `unique_id` (snake_case Struct field) and project scope. |
| `protoPayload.request.service_account.display_name` | Human-readable label supplied by the creator (often crafted to look benign). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.create` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/IaC client string (`gcloud.iam.service-accounts.create`, Terraform). |
| `timestamp`, `logName`, `insertId` | Creation time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and compare creator, `account_id`, and timing against approved Terraform/IaC pipelines or ticketed onboarding.
2. Search immediately after `timestamp` for `SetIamPolicy` ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)) granting project/folder/org roles to `protoPayload.response.email`.
3. Check for immediate credential minting or cross-account trust grants on the new account: [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), [google.iam.admin.v1.UploadServiceAccountKey](/events/gcp-google-iam-admin-v1-uploadserviceaccountkey/), [storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/), or [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/).
4. Pivot on `protoPayload.response.email` as `authenticationInfo.principalEmail` in Admin Activity and Data Access logs to verify whether the account has already authenticated.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates service account `metrics-exporter-sync@fantasticlogs-prod.iam.gserviceaccount.com` (`unique_id: 100000000000000000201`). No IAM role bindings or keys are created in this record alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.create invocation-id/90000000000000000000020000000008 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:28:15.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.CreateServiceAccount",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "iam.serviceAccounts.create",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/fantasticlogs-prod",
          "type": "iam.googleapis.com/Project"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/serviceAccounts/metrics-exporter-sync@fantasticlogs-prod.iam.gserviceaccount.com",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountRequest",
      "name": "projects/fantasticlogs-prod",
      "account_id": "metrics-exporter-sync",
      "service_account": {
        "display_name": "Metrics Exporter Sync"
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.admin.v1.ServiceAccount",
      "name": "projects/fantasticlogs-prod/serviceAccounts/metrics-exporter-sync@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000201",
      "email": "metrics-exporter-sync@fantasticlogs-prod.iam.gserviceaccount.com",
      "display_name": "Metrics Exporter Sync",
      "oauth2_client_id": "100000000000000000201"
    }
  },
  "insertId": "evt020000000008",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "metrics-exporter-sync@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000201"
    }
  },
  "timestamp": "2026-04-16T08:28:15.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T08:28:15.610000Z"
}
```

### Sources

- [IAM API: projects.serviceAccounts.create](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/create)
- [IAM Audit Logging Examples: Service Accounts](https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
