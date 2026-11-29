---
title: google.iam.admin.v1.DeleteServiceAccount
description: "Deletes a GCP service account identity, potentially disrupting dependent workloads."
tactics:
  - impact
techniques:
  - T1531
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact DeleteServiceAccount audit fields await lab capture."
---

### Event

`google.iam.admin.v1.DeleteServiceAccount` deletes a service account from a project, preventing workloads, keys, and impersonators from minting new tokens under that identity. Deleted service accounts can generally be undeleted via `UndeleteServiceAccount` within 30 days (subject to naming and IAM retention constraints); recreating a new service account with the same email creates a distinct identity with a different `unique_id` and does not automatically restore deleted keys.

### Security Context

Unauthorized deletion of critical application, CI/CD, backup, or security-monitoring service accounts disrupts dependent services and locks out automated workflows (`T1531`). Deletion does not erase historical Cloud Audit Logs or automatically remove stale `deleted:serviceAccount:...` bindings from IAM policies, which still preserve forensic attribution. Routine decommissioning uses the exact same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.DeleteServiceAccount`. Admin Activity logs are always enabled in `_Required`. Check `protoPayload.status` for failures and preserve `resource.labels.unique_id` in case undelete is needed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the service account. |
| `protoPayload.request.name`, `resource.labels.email_id` | Deleted service account email. |
| `protoPayload.resourceName`, `resource.labels.unique_id` | Immutable numeric unique ID needed for `UndeleteServiceAccount` recovery. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.delete` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify caller, target service account, and timing against approved decommissioning or Terraform state changes.
2. Inventory VMs, Cloud Run/Functions services, GKE Workload Identity bindings, and CI/CD pipelines depending on `resource.labels.email_id`, and check for auth failures (`401`/`403`) starting after `timestamp`.
3. Assess whether `UndeleteServiceAccount` (using `resource.labels.unique_id` within 30 days) is required rather than recreating an account with the same email.
4. Check surrounding destructive actions from the same caller such as [google.iam.admin.v1.DeleteServiceAccountKey](/events/gcp-google-iam-admin-v1-deleteserviceaccountkey/), [secretmanager.secrets.delete](/events/gcp-secretmanager-secrets-delete/), or [storage.buckets.delete](/events/gcp-storage-buckets-delete/).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes `bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com` (`unique_id: 100000000000000000011`). Dependent workloads, active outage impact, and prior activity are not shown in this record alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.delete invocation-id/90000000000000000000001111110011 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:55:08.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.DeleteServiceAccount",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000011",
        "permission": "iam.serviceAccounts.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/-/serviceAccounts/100000000000000000011",
          "type": "iam.googleapis.com/ServiceAccount"
        }
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000011",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.DeleteServiceAccountRequest",
      "name": "projects/fantasticlogs-prod/serviceAccounts/bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt001111110011",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000011"
    }
  },
  "timestamp": "2026-04-15T17:55:08.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T17:55:08.821987Z"
}
```

### Sources

- [IAM: Deleting and Undeleting Service Accounts](https://docs.cloud.google.com/iam/docs/service-accounts-delete-undelete)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
