---
title: iamcredentials.GenerateIdToken
description: "Generates a Google-signed OpenID Connect (OIDC) ID token by impersonating a GCP service account."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Service Account Credentials API Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; exact GenerateIdToken audit fields await lab capture."
---

### Event

`GenerateIdToken` on the IAM Service Account Credentials API (`iamcredentials.googleapis.com`) mints a short-lived (1-hour) Google-signed OpenID Connect (OIDC) identity token (`aud: request.audience`) asserting the identity of a target service account (requiring `iam.serviceAccounts.getOpenIdToken`, included in `roles/iam.serviceAccountTokenCreator`). Unlike OAuth access tokens ([generateAccessToken](/events/gcp-generateaccesstoken/)), OIDC ID tokens authenticate directly to Identity-Aware Proxy (IAP) protected web applications, private Cloud Run services, authenticated Cloud Functions, and external AWS/Azure OIDC federation trust policies.

### Security Context

Impersonating a service account to mint an OIDC ID token lets an attacker invoke privileged internal Cloud Run/Cloud Functions endpoints, authenticate through IAP web apps as an authorized service account, or pivot across clouds into AWS/Azure roles trusting that service account's `sub` (`T1548.005`). Because defenders often monitor only `GenerateAccessToken`, `GenerateIdToken` is a frequently overlooked impersonation vector. Service-to-service microservice invocations call this API routinely.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iamcredentials.googleapis.com` and `protoPayload.methodName: GenerateIdToken`. **Critical blind spot & enablement trap:** `iamcredentials.googleapis.com` Data Access logs are **disabled by default**, you **cannot** enable Data Access audit logs independently on `iamcredentials.googleapis.com`, and Google classifies `GenerateIdToken` (`iam.serviceAccounts.getOpenIdToken`) under **`ADMIN_READ`** (not `DATA_READ`)—teams must enable **`ADMIN_READ`** (alongside `DATA_READ` for `GenerateAccessToken`) on **`iam.googleapis.com`** (*Identity and Access Management (IAM) API*) or globally on **`allServices`**, and hold `roles/logging.privateLogViewer` to inspect `_Default`. The minted JWT token string is never logged.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Impersonating caller requesting the OIDC ID token. |
| `protoPayload.request.name`, `resource.labels.email_id` | Target service account whose identity is asserted in the signed ID token. |
| `protoPayload.request.audience` | Intended target URL, IAP OAuth client ID, or cross-cloud audience (e.g., `https://admin-api-xyz.a.run.app` or `sts.amazonaws.com`). |
| `protoPayload.request.includeEmail` | Whether the target service account's `email` claim was embedded in the token. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.getOpenIdToken` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client (`gcloud.auth.print-identity-token`). |
| `timestamp`, `logName`, `insertId` | Issuance time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Inspect `protoPayload.request.audience` to identify **which** Cloud Run service, Cloud Function, IAP application, or external cloud provider the caller targeted.
2. Verify whether `principalEmail` is authorized to impersonate `resource.labels.email_id` and check recent [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/) grants of `roles/iam.serviceAccountTokenCreator`.
3. Correlate downstream HTTP request logs on the targeted Cloud Run/Cloud Functions service or [iap.AuthorizeUser](/events/gcp-iap-authorizeuser/) within 1 hour after `timestamp` (or check AWS CloudTrail `AssumeRoleWithWebIdentity` if `audience` points to AWS).
4. Check companion `iamcredentials.googleapis.com` calls from the same caller: [generateAccessToken](/events/gcp-generateaccesstoken/), [iam.serviceAccountKeys.implicitDelegation](/events/gcp-iam-serviceaccountkeys-implicitdelegation/), and [iam.serviceAccounts.signJwt](/events/gcp-iam-serviceaccounts-signjwt/).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls `GenerateIdToken` for `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com` targeting internal Cloud Run service `https://internal-billing-admin-uc.a.run.app`. The signed OIDC token is omitted by Cloud Audit Logs, and no subsequent HTTP request to Cloud Run is shown. Exact field presence remains unverified against a live lab capture.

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
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.auth.print-identity-token invocation-id/90000000000000000000020000000009 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:34:09.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iamcredentials.googleapis.com",
    "methodName": "GenerateIdToken",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000001",
        "permission": "iam.serviceAccounts.getOpenIdToken",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000001",
    "request": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.GenerateIdTokenRequest",
      "name": "projects/-/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "audience": "https://internal-billing-admin-uc.a.run.app",
      "includeEmail": true
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.GenerateIdTokenResponse"
    }
  },
  "insertId": "evt020000000009",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000001"
    }
  },
  "timestamp": "2026-04-16T08:34:09.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:34:09.610000Z"
}
```

### Sources

- [IAM Credentials API: generateIdToken](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateIdToken)
- [IAM Service Account Credentials API Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
