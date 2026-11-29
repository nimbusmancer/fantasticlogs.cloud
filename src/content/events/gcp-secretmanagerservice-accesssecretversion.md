---
title: SecretManagerService.AccessSecretVersion
description: "Retrieves the plaintext payload of a Google Cloud Secret Manager secret version."
tactics:
  - credential-access
techniques:
  - T1555.006
csp: GCP
service: GCP - Secret Manager
tags: ["GCP", "Secret Manager"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact AccessSecretVersion response and delegation fields await lab capture."
---

### Event

`google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion` returns the sensitive payload bytes of a specific Secret Manager secret version (distinct from metadata-only `GetSecretVersion`). Callers often request the `versions/latest` alias, which resolves to the most recently added version (not necessarily enabled); compare `request.name` against `resourceName` / `response.name` to identify the exact version number accessed.

### Security Context

Unauthorized access to Secret Manager payloads harvests database passwords, API keys, TLS private keys, and service credentials directly from the cloud secret store (`T1555.006`, GCP equivalent of AWS `secretsmanager:GetSecretValue`). Bursts of `AccessSecretVersion` calls across many secrets from a human account, external IP, or newly impersonated service account are high-fidelity credential-dumping signals. Applications fetch secrets routinely, so baseline normal workload identities and call rates.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: secretmanager.googleapis.com` and `protoPayload.methodName: google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion`. **Critical blind spot:** Secret Manager `DATA_READ` Data Access logs are **disabled by default** — you must explicitly enable `DATA_READ` for `secretmanager.googleapis.com` at the organization, folder, or project level (and hold `roles/logging.privateLogViewer` to inspect `_Default`), or secret reads go completely unlogged. Secret plaintext payloads are never written to Cloud Audit Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Effective principal reading the secret version. |
| `protoPayload.authenticationInfo.serviceAccountDelegationInfo` | Upstream impersonator chain when accessed via [generateAccessToken](/events/gcp-generateaccesstoken/) or delegated credentials. |
| `protoPayload.request.name`, `protoPayload.resourceName`, `protoPayload.response.name` | Requested alias (`versions/latest`) versus resolved project number and concrete version number (`versions/3`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `secretmanager.versions.access` permission and any failure/denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP (watch for external IPs vs. GCE/GKE/Cloud Run private traffic) and client string. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, access time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm the read succeeded (`protoPayload.status` empty/OK) and compare `principalEmail`, `serviceAccountDelegationInfo`, `callerIp`, and `callerSuppliedUserAgent` against expected application workloads.
2. Check for bursts of `AccessSecretVersion` or preceding [SecretManagerService.ListSecrets](/events/gcp-secretmanagerservice-listsecrets/) calls across unrelated secrets by the same caller — a strong indicator of automated secret harvesting.
3. Correlate upstream impersonation ([generateAccessToken](/events/gcp-generateaccesstoken/)), key creation ([google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/)), or follow-on log wiping ([google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/)) and secret sabotage ([secretmanager.secrets.delete](/events/gcp-secretmanager-secrets-delete/)).
4. Rotate every exposed secret on its downstream system (database, SaaS API, third-party provider) — disabling or destroying the Secret Manager version alone does not revoke the leaked credential.

### Sample Event

**Synthetic scenario.** `bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com` (delegated from `draco@fantasticlogs.cloud`) reads `versions/latest` of `bowtruckle-prod-db-master-pass`, resolving to version `3`. The secret payload is omitted by Cloud Audit Logs, and neither prior token generation nor downstream credential use is shown. Exact response and delegation field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com",
      "principalSubject": "serviceAccount:bowtruckle-secrets@fantasticlogs-prod.iam.gserviceaccount.com",
      "serviceAccountDelegationInfo": [
        {
          "firstPartyPrincipal": {
            "principalEmail": "draco@fantasticlogs.cloud"
          }
        }
      ]
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.secrets.versions.access invocation-id/90000000000000000000010000000010 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:08:33.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "secretmanager.googleapis.com",
    "methodName": "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
    "authorizationInfo": [
      {
        "resource": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/3",
        "permission": "secretmanager.versions.access",
        "granted": true,
        "resourceAttributes": {
          "service": "secretmanager.googleapis.com",
          "name": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/3",
          "type": "secretmanager.googleapis.com/SecretVersion"
        }
      }
    ],
    "resourceName": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/3",
    "request": {
      "@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionRequest",
      "name": "projects/fantasticlogs-prod/secrets/bowtruckle-prod-db-master-pass/versions/latest"
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionResponse",
      "name": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/3"
    }
  },
  "insertId": "evt010000000010",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
      "service": "secretmanager.googleapis.com"
    }
  },
  "timestamp": "2026-04-15T17:08:33.421987Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-15T17:08:33.821987Z"
}
```

### Sources

- [Secret Manager: Access a Secret Version](https://docs.cloud.google.com/secret-manager/docs/access-secret-version)
- [Configure Data Access Audit Logs](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [Secret Manager Audit Logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
