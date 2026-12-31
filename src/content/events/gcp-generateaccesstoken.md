---
title: generateAccessToken
description: "Generates a short-lived OAuth 2.0 access token by impersonating a GCP service account."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Service Account Credentials API Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; exact GenerateAccessToken request/response and delegates logging awaits lab capture."
---

### Event

`GenerateAccessToken` on the IAM Service Account Credentials API (`iamcredentials.googleapis.com`) mints a short-lived OAuth 2.0 access token for a target service account via impersonation (requiring `iam.serviceAccounts.getAccessToken`, typically via `roles/iam.serviceAccountTokenCreator`). Default lifetime is 1 hour (up to 12 hours if permitted by `constraints/iam.allowServiceAccountCredentialLifetimeExtension`). The token grants the target service account's IAM permissions constrained by the requested OAuth `scope`.

### Security Context

Unauthorized service account impersonation is GCP's primary short-lived privilege-escalation mechanism (`T1548.005`), analogous to AWS `sts:AssumeRole`. Because no downloadable JSON key is created, it bypasses `constraints/iam.disableServiceAccountKeyCreation`. Legitimate CI/CD pipelines, Terraform runs, and developers using `--impersonate-service-account` call this API routinely; token issuance alone does not prove credential theft or downstream abuse.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iamcredentials.googleapis.com` and `protoPayload.methodName: GenerateAccessToken`. **Critical blind spot & enablement trap:** `iamcredentials.googleapis.com` Data Access logs are **disabled by default**, and you **cannot** enable Data Access audit logs for `iamcredentials.googleapis.com` independently in IAM `auditConfigs`—teams must enable `DATA_READ` (plus `ADMIN_READ` to also capture `GenerateIdToken`, `SignJwt`, and `SignBlob`) on **`iam.googleapis.com`** (*Identity and Access Management (IAM) API*) or globally on **`allServices`**, and hold `roles/logging.privateLogViewer` to inspect `_Default`. The minted bearer token is never logged.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Impersonating caller requesting the short-lived access token. |
| `protoPayload.request.name`, `resource.labels.email_id` | Target service account whose privileges are being assumed. |
| `protoPayload.request.scope`, `protoPayload.request.lifetime` | Requested OAuth scopes (watch for `cloud-platform`) and token duration (watch for extended lifetimes >`3600s`). |
| `protoPayload.response.expireTime` | Window during which the minted token can be used for downstream API calls. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.getAccessToken` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context (`gcloud.auth.print-access-token` or SDK). |
| `timestamp`, `logName`, `insertId` | Issuance time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify whether the caller (`principalEmail`) is authorized to impersonate `resource.labels.email_id`; check recent [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/) grants of `roles/iam.serviceAccountTokenCreator`.
2. Check if `protoPayload.request.delegates` is present (chained impersonation — see [iam.serviceAccountKeys.implicitDelegation](/events/gcp-iam-serviceaccountkeys-implicitdelegation/)) or if the caller also invoked [iam.serviceAccounts.signJwt](/events/gcp-iam-serviceaccounts-signjwt/).
3. Pivot on `resource.labels.email_id` as `authenticationInfo.principalEmail` (and `principalEmail` inside `serviceAccountDelegationInfo`) between `timestamp` and `response.expireTime` across Admin Activity and Data Access logs (e.g., [bigquery.jobs.insert](/events/gcp-bigquery-jobs-insert/), [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/), [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/)).
4. Review whether the target service account holds broader permissions than the caller and whether shorter lifetimes or VPC Service Controls should restrict impersonation.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls `GenerateAccessToken` to mint a 1-hour `cloud-platform` OAuth token for `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com`. Token material is omitted by Cloud Audit Logs, and no downstream API calls are shown. Exact field presence remains unverified against a live lab capture.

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
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.auth.print-access-token invocation-id/90000000000000000000000000000101 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T16:24:57.998877665Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iamcredentials.googleapis.com",
    "methodName": "GenerateAccessToken",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000001",
        "permission": "iam.serviceAccounts.getAccessToken",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000001",
    "request": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.GenerateAccessTokenRequest",
      "name": "projects/-/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "scope": [
        "https://www.googleapis.com/auth/cloud-platform"
      ],
      "lifetime": "3600s"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.GenerateAccessTokenResponse",
      "expireTime": "2026-04-15T17:24:57.998877Z"
    }
  },
  "insertId": "evt0000000101",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000001"
    }
  },
  "timestamp": "2026-04-15T16:24:58.198877Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-15T16:24:58.598877Z"
}
```

### Sources

- [IAM Credentials API: generateAccessToken](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken)
- [Service Account Impersonation](https://docs.cloud.google.com/iam/docs/service-account-impersonation)
- [IAM Service Account Credentials API Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
