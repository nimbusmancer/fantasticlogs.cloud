---
title: iam.serviceAccounts.signJwt
description: "Signs an arbitrary JWT claim payload using a service account's Google-managed private key."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Service Account Credentials API Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; SignJwt request.payload logging vs redaction awaits lab capture."
---

### Event

`SignJwt` on the IAM Service Account Credentials API (`iamcredentials.googleapis.com`) signs a caller-supplied JSON Web Token (JWT) payload using a target service account's Google-managed signing key (requiring `iam.serviceAccounts.signJwt`, included in `roles/iam.serviceAccountTokenCreator`). Unlike [generateAccessToken](/events/gcp-generateaccesstoken/), `SignJwt` returns a signed JWT directly — which the caller can either exchange at `https://oauth2.googleapis.com/token` for an OAuth access token (including with Google Workspace Domain-Wide Delegation `sub` impersonation claims if configured) or present directly to IAP / self-signed JWT APIs.

### Security Context

Abusing `SignJwt` provides an alternate impersonation and privilege-escalation path (`T1548.005`) — and is especially dangerous on service accounts granted Google Workspace Domain-Wide Delegation, where signing a JWT with a `sub` claim lets an attacker impersonate Workspace Super Admins or arbitrary users without holding a downloaded service-account key. Legitimate workload authentication and custom token brokers call the same API; signing alone does not prove a subsequent token exchange succeeded.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iamcredentials.googleapis.com` and `protoPayload.methodName: SignJwt`. **Critical blind spot & enablement trap:** `iamcredentials.googleapis.com` Data Access logs are **disabled by default**, you **cannot** enable Data Access audit logs independently on `iamcredentials.googleapis.com`, and Google classifies `SignJwt` (`iam.serviceAccounts.signJwt`) under **`ADMIN_READ`** (not `DATA_READ`)—teams must enable **`ADMIN_READ`** (alongside `DATA_READ` for `GenerateAccessToken`) on **`iam.googleapis.com`** (*Identity and Access Management (IAM) API*) or globally on **`allServices`**, and hold `roles/logging.privateLogViewer` to inspect `_Default`. Verify in your environment whether `protoPayload.request.payload` is logged verbatim or redacted; the returned `signedJwt` signature is omitted from audit logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Caller requesting the JWT signature. |
| `protoPayload.request.name`, `resource.labels.email_id` | Target service account whose Google-managed key signed the JWT. |
| `protoPayload.request.payload` | Submitted JWT claims when logged (`iss`, `aud`, `scope`, `sub` for Workspace Domain-Wide Delegation, `iat`, `exp`). |
| `protoPayload.response.keyId` | 40-character hexadecimal ID of the Google-managed signing key used. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.signJwt` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Signing time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify whether the caller is authorized to sign JWTs as `resource.labels.email_id`; check recent [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/) grants of `roles/iam.serviceAccountTokenCreator`.
2. Inspect `protoPayload.request.payload` (when present) for `aud: "https://oauth2.googleapis.com/token"`, broad `scope` values, or a `sub` claim targeting a Google Workspace user (Domain-Wide Delegation abuse).
3. Check whether the target service account has Domain-Wide Delegation enabled in Google Workspace Admin Console and review Workspace Audit Logs if so.
4. Pivot on `resource.labels.email_id` in subsequent Cloud Audit Logs (and compare with [generateAccessToken](/events/gcp-generateaccesstoken/) or [iam.serviceAccountKeys.implicitDelegation](/events/gcp-iam-serviceaccountkeys-implicitdelegation/)) across the JWT's `iat`–`exp` window.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls `SignJwt` on `demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com` with an inert OAuth token-exchange claim set (`iat`/`exp` aligned to `timestamp`). The returned `signedJwt` string is omitted, and neither token exchange nor downstream API calls are shown. Exact `request.payload` disclosure vs. redaction remains unverified against a live lab capture.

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
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.sign-jwt invocation-id/90000000000000000000001111111101 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:01:18.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iamcredentials.googleapis.com",
    "methodName": "SignJwt",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000100",
        "permission": "iam.serviceAccounts.signJwt",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000100",
    "request": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.SignJwtRequest",
      "name": "projects/-/serviceAccounts/demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com",
      "payload": "{\"iss\":\"demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com\",\"aud\":\"https://oauth2.googleapis.com/token\",\"scope\":\"https://www.googleapis.com/auth/cloud-platform\",\"iat\":1776272478,\"exp\":1776276078}"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.SignJwtResponse",
      "keyId": "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"
    }
  },
  "insertId": "evt001111111101",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "demiguise-inference@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000100"
    }
  },
  "timestamp": "2026-04-15T17:01:18.421987Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-15T17:01:18.821987Z"
}
```

### Sources

- [IAM Credentials API: signJwt](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/signJwt)
- [Managing Access to Service Accounts](https://docs.cloud.google.com/iam/docs/service-account-permissions)
- [IAM Service Account Credentials API Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
