---
title: google.iam.admin.v1.DeleteServiceAccountKey
description: "Permanently deletes a user-managed service-account key."
tactics:
  - stealth
  - impact
techniques:
  - T1070
  - T1531
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact DeleteServiceAccountKey audit fields await lab capture."
---

### Event

`google.iam.admin.v1.DeleteServiceAccountKey` permanently removes a specific user-managed key (`40`-character hex key ID) from a service account. Deleting a key cannot be undone and stops future token exchanges using that private key, but it does **not** revoke short-lived OAuth access tokens already minted with that key (which remain valid until expiry, typically up to 1 hour).

### Security Context

Unauthorized key deletion serves two distinct adversary goals: cleaning up a short-lived backdoor key created earlier to hide persistence from live IAM inventories (`T1070`, contextual to evidenced cleanup intent), or disrupting legitimate production automation and integrations (`T1531`). Deletion never erases historical Cloud Audit Logs recording the key's creation or use. Routine key rotation and incident containment use the exact same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.DeleteServiceAccountKey`. Admin Activity logs are always enabled in `_Required`. Match the 40-hex key ID in `protoPayload.request.name` / `protoPayload.resourceName` against earlier key-creation and usage logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the service account key. |
| `protoPayload.request.name`, `protoPayload.resourceName` | Full resource path containing the deleted 40-hex key ID. |
| `resource.labels.email_id`, `resource.labels.unique_id` | Owning service account email and numeric unique ID. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccountKeys.delete` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and match the deleted key ID against earlier [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/) or [google.iam.admin.v1.UploadServiceAccountKey](/events/gcp-google-iam-admin-v1-uploadserviceaccountkey/) events — a key created and deleted within minutes or hours is a strong cleanup indicator.
2. Search historical Cloud Audit Logs where `protoPayload.authenticationInfo.serviceAccountKeyName` matches the deleted key ID to reconstruct every API call made before deletion.
3. Check for alternate persistence established right before deletion (such as [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/), [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), or a second key).
4. If the key belonged to a production workload rather than an attacker, assess outage impact and watch for lingering short-lived tokens active for up to 1 hour post-deletion.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes user-managed key `a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4` from `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com`. Neither the key's prior creation, API usage, nor alternative persistence is shown in this record alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.keys.delete invocation-id/90000000000000000000001111110010 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:33:21.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.DeleteServiceAccountKey",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000001/keys/a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
        "permission": "iam.serviceAccountKeys.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/-/serviceAccounts/100000000000000000001/keys/a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
          "type": "iam.googleapis.com/ServiceAccountKey"
        }
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000001/keys/a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.DeleteServiceAccountKeyRequest",
      "name": "projects/fantasticlogs-prod/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com/keys/a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt001111110010",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000001"
    }
  },
  "timestamp": "2026-04-15T17:33:21.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T17:33:21.821987Z"
}
```

### Sources

- [IAM: Create and Delete Service Account Keys](https://docs.cloud.google.com/iam/docs/keys-create-delete)
- [IAM Audit Logging Examples: Service Accounts](https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1070](https://attack.mitre.org/techniques/T1070/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
