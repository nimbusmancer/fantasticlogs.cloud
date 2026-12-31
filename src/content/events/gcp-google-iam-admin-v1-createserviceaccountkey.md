---
title: google.iam.admin.v1.CreateServiceAccountKey
description: "Creates a downloadable user-managed private key for a GCP service account."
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

`google.iam.admin.v1.CreateServiceAccountKey` creates a new Google-generated user-managed RSA key pair for a service account and returns the private key (`TYPE_GOOGLE_CREDENTIALS_FILE` JSON or `TYPE_PKCS12_FILE`) once to the caller. By default, user-managed keys remain valid until manually disabled, deleted, or expired by `constraints/iam.serviceAccountKeyExpiryHours` (organizations created on or after May 3, 2024 enforce `constraints/iam.disableServiceAccountKeyCreation` by default).

### Security Context

Minting an unauthorized service account JSON key creates long-lived, portable off-GCP credentials (`T1098.001`) that survive human password resets and MFA changes, and can grant elevated privileges if the target service account holds broader roles than the caller. Private key creation is a top cloud persistence signal (GCP equivalent of AWS `iam:CreateAccessKey`); legitimate legacy workloads still use keys where Workload Identity Federation has not yet been adopted.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.CreateServiceAccountKey`. Admin Activity logs are always enabled in `_Required`. Cloud Audit Logs record the 40-character hexadecimal key ID in `protoPayload.response.name` while omitting private key material (`privateKeyData`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity minting the service account key. |
| `protoPayload.request.name`, `resource.labels.email_id` | Target service account whose privileges the new key inherits. |
| `protoPayload.response.name` | Full key resource path (`projects/{project}/serviceAccounts/{email}/keys/{key_id}`); note that subsequent audit logs prepend `//iam.googleapis.com/` in `authenticationInfo.serviceAccountKeyName` (`//iam.googleapis.com/projects/.../keys/{key_id}`), so normalize the prefix or match on the 40-hex key ID. |
| `protoPayload.response.key_origin`, `protoPayload.response.key_type`, `protoPayload.response.valid_before_time` | Snake_case Struct fields confirming `USER_MANAGED` / `GOOGLE_PROVIDED` origin and key expiry (`9999-12-31T23:59:59Z` indicates no org-policy expiry). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccountKeys.create` permission and any failure status (such as org-policy denial). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify whether `constraints/iam.disableServiceAccountKeyCreation` should have blocked user-managed key creation; compare actor, target service account, and timing against approved exceptions.
2. Evaluate the target service account's IAM roles across projects, folders, and organizations, and inspect whether the caller also tried [google.iam.admin.v1.UploadServiceAccountKey](/events/gcp-google-iam-admin-v1-uploadserviceaccountkey/) or [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/).
3. Pivot on the created key across Admin Activity and Data Access logs by prepending `//iam.googleapis.com/` to `protoPayload.response.name` when querying `protoPayload.authenticationInfo.serviceAccountKeyName` (or matching the 40-hex key ID suffix) alongside `resource.labels.email_id` to detect immediate use of the newly minted key from external IPs.
4. During containment, disable/delete the key ([google.iam.admin.v1.DeleteServiceAccountKey](/events/gcp-google-iam-admin-v1-deleteserviceaccountkey/)), keeping in mind that short-lived OAuth tokens already exchanged using the key remain valid until expiration (typically up to 1 hour).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates a `USER_MANAGED`, `GOOGLE_PROVIDED` RSA-2048 JSON key (`a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4`) with no expiration for `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com`. Private key bytes are omitted by Cloud Audit Logs, and no subsequent key use is shown. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud",
      "principalSubject": "user:draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.keys.create invocation-id/90000000000000000000000000000001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T13:42:11.123456789Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000001",
        "permission": "iam.serviceAccountKeys.create",
        "granted": true,
        "resourceAttributes": {
          "name": "projects/-/serviceAccounts/100000000000000000001",
          "service": "iam.googleapis.com",
          "type": "iam.googleapis.com/ServiceAccountKey"
        }
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000001",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest",
      "name": "projects/fantasticlogs-prod/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "private_key_type": "TYPE_GOOGLE_CREDENTIALS_FILE",
      "key_algorithm": "KEY_ALG_RSA_2048"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.admin.v1.ServiceAccountKey",
      "name": "projects/fantasticlogs-prod/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com/keys/a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
      "valid_after_time": "2026-04-15T13:42:11Z",
      "valid_before_time": "9999-12-31T23:59:59Z",
      "key_algorithm": "KEY_ALG_RSA_2048",
      "key_origin": "GOOGLE_PROVIDED",
      "key_type": "USER_MANAGED"
    }
  },
  "insertId": "evt0000000001",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000001"
    }
  },
  "timestamp": "2026-04-15T13:42:11.323456Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T13:42:11.723456Z"
}
```

### Sources

- [IAM: Create and Delete Service Account Keys](https://docs.cloud.google.com/iam/docs/keys-create-delete)
- [IAM Audit Logging Examples: Service Accounts](https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
