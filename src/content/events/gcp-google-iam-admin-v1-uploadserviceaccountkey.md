---
title: google.iam.admin.v1.UploadServiceAccountKey
description: "Uploads an externally generated X.509 public key certificate to a GCP service account."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Audit Logging Service Accounts examples; MITRE ATT&CK v19.1). Sample is synthetic; preserves documented snake_case Struct serialization for ServiceAccountKey fields."
---

### Event

`google.iam.admin.v1.UploadServiceAccountKey` binds an externally generated RSA public key (wrapped as a base64-encoded X.509 v3 certificate) to an existing GCP service account. Because the private key never touches Google Cloud, whoever generated the key pair offline can immediately exchange signed JWTs for Google OAuth access tokens as that service account. Organizations created on or after May 3, 2024 enforce `constraints/iam.disableServiceAccountKeyUpload` by default.

### Security Context

Uploading an attacker-controlled public key adds a stealthy `USER_PROVIDED` persistence credential (`T1098.001`) that can slip past naive detections monitoring only [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/) or policies enforcing only `disableServiceAccountKeyCreation` without `disableServiceAccountKeyUpload`. The upload itself is still recorded in Admin Activity logs; certificate expiry, key deletion, and service-account disablement still limit use.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.UploadServiceAccountKey`. Admin Activity logs are always enabled in `_Required`. Both `CreateServiceAccountKey` and `UploadServiceAccountKey` check the same `iam.serviceAccountKeys.create` permission, so detections should alert on **both** `methodName` values.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity uploading the external public certificate to the service account. |
| `protoPayload.request.name`, `resource.labels.email_id` | Target service account whose privileges the uploaded key inherits. |
| `protoPayload.response.name` | Full key resource path (`projects/{project}/serviceAccounts/{email}/keys/{key_id}`); note that subsequent audit logs prepend `//iam.googleapis.com/` in `authenticationInfo.serviceAccountKeyName`, so prepend the prefix or match on the 40-hex key ID. |
| `protoPayload.response.key_origin`, `protoPayload.response.key_type`, `protoPayload.response.valid_before_time` | Snake_case Struct fields distinguishing `USER_PROVIDED` uploaded keys from `GOOGLE_PROVIDED` keys and showing certificate expiration. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccountKeys.create` permission and any org-policy denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify why `constraints/iam.disableServiceAccountKeyUpload` did not block the upload; `USER_PROVIDED` keys are rare in modern GCP estates and warrant immediate verification.
2. Inspect the target service account's IAM bindings across projects, folders, and organizations, and check certificate validity (`valid_after_time` / `valid_before_time`).
3. Pivot on the uploaded key across subsequent Cloud Audit Logs by prepending `//iam.googleapis.com/` to `protoPayload.response.name` when querying `protoPayload.authenticationInfo.serviceAccountKeyName` (or matching on the 40-hex key ID) alongside `resource.labels.email_id` for external API usage.
4. During containment, delete the uploaded key ([google.iam.admin.v1.DeleteServiceAccountKey](/events/gcp-google-iam-admin-v1-deleteserviceaccountkey/)) — rotating other keys on the service account does not revoke an uploaded `USER_PROVIDED` key.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` uploads an external RSA-2048 X.509 certificate (`key_origin: USER_PROVIDED`, 1-year validity, key ID `b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5`) to `demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com`. Base64 certificate bytes (`public_key_data`) are omitted in this illustration, and no subsequent authentication is shown. Exact `public_key_data` inclusion/redaction in Cloud Audit Logs remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.keys.upload invocation-id/90000000000000000000001111110101 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T13:48:17.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.UploadServiceAccountKey",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000100",
        "permission": "iam.serviceAccountKeys.create",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/-/serviceAccounts/100000000000000000100",
          "type": "iam.googleapis.com/ServiceAccountKey"
        }
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000100",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.UploadServiceAccountKeyRequest",
      "name": "projects/fantasticlogs-prod/serviceAccounts/demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.admin.v1.ServiceAccountKey",
      "name": "projects/fantasticlogs-prod/serviceAccounts/demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com/keys/b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5",
      "valid_after_time": "2026-04-15T13:48:17Z",
      "valid_before_time": "2027-04-15T13:48:17Z",
      "key_algorithm": "KEY_ALG_RSA_2048",
      "key_origin": "USER_PROVIDED",
      "key_type": "USER_MANAGED"
    }
  },
  "insertId": "evt001111110101",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000100"
    }
  },
  "timestamp": "2026-04-15T13:48:17.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T13:48:17.821987Z"
}
```

### Sources

- [IAM: Upload Public Key for Service Account](https://docs.cloud.google.com/iam/docs/keys-upload)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
