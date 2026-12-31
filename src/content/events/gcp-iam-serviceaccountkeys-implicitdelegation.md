---
title: iam.serviceAccounts.implicitDelegation
description: "Chained multi-hop service account impersonation via GenerateAccessToken with delegates."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Service Account Credentials API Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; exact chained delegates authorizationInfo entries await lab capture."
---

### Event

`iam.serviceAccounts.implicitDelegation` is an IAM **permission** (not a standalone API method) checked during chained service-account impersonation calls (`GenerateAccessToken`, `GenerateIdToken`, `SignBlob`, `SignJwt`) on `iamcredentials.googleapis.com` when `request.delegates` is populated. In an `A → B → C` delegation chain, `A` needs `iam.serviceAccounts.implicitDelegation` on intermediate service account `B`, and `B` needs `iam.serviceAccounts.getAccessToken` (or the target method permission) on final service account `C` — letting `A` obtain a token for `C` even without direct permissions on `C`.

### Security Context

Abusing multi-hop delegation chains lets an attacker pivot across intermediate service accounts to reach a privileged target they cannot impersonate directly (`T1548.005`). Every hop still requires explicit IAM bindings (often via `roles/iam.serviceAccountTokenCreator`), so implicit delegation is a transitive privilege-escalation path rather than an IAM bypass. Multi-project CI/CD and cross-team automation occasionally use delegation chains legitimately.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iamcredentials.googleapis.com` and `protoPayload.methodName: GenerateAccessToken` (or `GenerateIdToken`/`SignJwt`/`SignBlob`, which are logged under `ADMIN_READ`) where `protoPayload.request.delegates` is non-empty. **Critical blind spot & enablement trap:** `iamcredentials.googleapis.com` Data Access logs are **disabled by default**, and you **cannot** enable Data Access audit logs independently on `iamcredentials.googleapis.com`—teams must enable `DATA_READ` (and `ADMIN_READ` to cover `GenerateIdToken`/`SignJwt`/`SignBlob`) on **`iam.googleapis.com`** (*Identity and Access Management (IAM) API*) or globally on **`allServices`** across both intermediate and target service accounts' projects/organization, and hold `roles/logging.privateLogViewer` to inspect `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Origin identity (`A`) initiating the chained impersonation call. |
| `protoPayload.request.delegates` | Ordered list of intermediate service accounts (`B`, ...) traversed in the delegation chain. |
| `protoPayload.request.name`, `resource.labels.email_id` | Terminal target service account (`C`) whose OAuth token is minted. |
| `protoPayload.authorizationInfo` | Checked `iam.serviceAccounts.implicitDelegation` and `iam.serviceAccounts.getAccessToken` permissions across hops. |
| `protoPayload.request.scope`, `protoPayload.request.lifetime`, `protoPayload.response.expireTime` | Requested OAuth scopes, token lifetime, and expiration window for downstream correlation. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and SDK/client string. |
| `timestamp`, `logName`, `insertId` | Issuance time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Reconstruct the full trust chain (`principalEmail` → `request.delegates[]` → `resource.labels.email_id`) and verify whether every hop's service-account IAM policy ([google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/)) was intentionally authorized.
2. Compare the caller's permissions against the terminal target's effective roles to determine whether the chain bypassed least-privilege boundaries.
3. Pivot on `resource.labels.email_id` as `authenticationInfo.principalEmail` (and inspect `serviceAccountDelegationInfo`) between `timestamp` and `response.expireTime` across Admin Activity and Data Access logs.
4. Check for related direct impersonation ([generateAccessToken](/events/gcp-generateaccesstoken/)) or signing calls ([iam.serviceAccounts.signJwt](/events/gcp-iam-serviceaccounts-signjwt/)) from the same caller or IP.

### Sample Event

**Synthetic scenario.** `pipeline-runner@fantasticlogs-prod.iam.gserviceaccount.com` calls `GenerateAccessToken` with `delegates` pointing through `bowtruckle-secrets` to mint a 1-hour `cloud-platform` token for `phoenix-backup`. Token material is omitted and no downstream API calls are shown. Exact multi-hop `authorizationInfo` logging remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "pipeline-runner@fantasticlogs-prod.iam.gserviceaccount.com"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-api-python-client/2.154.0 (gzip)",
      "requestAttributes": {
        "time": "2026-04-15T16:42:11.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iamcredentials.googleapis.com",
    "methodName": "GenerateAccessToken",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000011",
        "permission": "iam.serviceAccounts.implicitDelegation",
        "granted": true,
        "resourceAttributes": {}
      },
      {
        "resource": "projects/-/serviceAccounts/100000000000000000010",
        "permission": "iam.serviceAccounts.getAccessToken",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000010",
    "request": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.GenerateAccessTokenRequest",
      "name": "projects/-/serviceAccounts/phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
      "delegates": [
        "projects/-/serviceAccounts/bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com"
      ],
      "scope": [
        "https://www.googleapis.com/auth/cloud-platform"
      ],
      "lifetime": "3600s"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.GenerateAccessTokenResponse",
      "expireTime": "2026-04-15T17:42:11.221987Z"
    }
  },
  "insertId": "evt001111111010",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000010"
    }
  },
  "timestamp": "2026-04-15T16:42:11.421987Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-15T16:42:11.821987Z"
}
```

### Sources

- [IAM: Create Short-Lived Credentials via Delegated Impersonation](https://docs.cloud.google.com/iam/docs/create-short-lived-credentials-delegated)
- [IAM Credentials API: generateAccessToken](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken)
- [IAM Service Account Credentials API Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
