---
title: SecurityTokenService.ExchangeToken
description: "Exchanges an external OIDC, AWS, or SAML credential for a short-lived GCP Security Token Service federated token."
tactics:
  - initial-access
  - privilege-escalation
  - stealth
  - lateral-movement
techniques:
  - T1078.004
  - T1550.001
csp: GCP
service: GCP - Security Token Service
tags: ["GCP", "STS", "Workload Identity Federation"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact ExchangeToken metadata.mapped_principal and log stream fields await lab capture."
---

### Event

`google.identity.sts.v1.SecurityTokenService.ExchangeToken` on `sts.googleapis.com` validates an external identity provider's assertion (such as a GitHub Actions OIDC JWT, AWS SigV4 signed request, or Azure managed identity token) against a configured Workload Identity Pool Provider and returns a short-lived Google Cloud federated access token. The federated principal (`principal://iam.googleapis.com/...`) can then call GCP APIs directly or impersonate a GCP service account via [generateAccessToken](/events/gcp-generateaccesstoken/).

### Security Context

Token exchange is the keyless initial-access entry point for compromised CI/CD workflows, stolen external OIDC tokens, or rogue Workload Identity Pool Providers ([WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider](/events/gcp-iam-createworkloadidentitypoolprovider/)) (`T1078.004`, `T1550.001`, GCP parity with AWS `sts:AssumeRoleWithWebIdentity`). Legitimate GitHub Actions, GitLab CI, and multi-cloud workloads call `ExchangeToken` continuously, so focus on anomalous `principalSubject` values, unexpected `callerIp` networks, or newly created providers.

### Log Source

Google Cloud Audit Logs (**Data Access**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: sts.googleapis.com` and `protoPayload.methodName: google.identity.sts.v1.SecurityTokenService.ExchangeToken`. **Critical blind spot:** `sts.googleapis.com` Data Access logs (`ADMIN_READ`/`DATA_READ`) are **disabled by default** — you must explicitly enable Data Access audit logs for `sts.googleapis.com` in the project hosting the Workload Identity Pool (and hold `roles/logging.privateLogViewer` to inspect `_Default`). External assertion tokens and returned access tokens are never logged.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalSubject` | External federated subject claim (e.g., GitHub `repo:org/repo:ref:refs/heads/main`, AWS role ARN, or OIDC `sub`). |
| `protoPayload.metadata.mapped_principal` | Resulting GCP federated principal URI (`principal://iam.googleapis.com/projects/.../subject/...`) used to correlate downstream API calls. |
| `protoPayload.resourceName` | Workload Identity Pool Provider that trusted and validated the external credential. |
| `protoPayload.request.scope`, `protoPayload.request.subjectTokenType` | Requested GCP OAuth scopes and external token format (`urn:ietf:params:oauth:token-type:jwt`, `aws4`, `saml2`). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP (e.g., CI runner vs. unexpected external host) and client string. |
| `protoPayload.status`, `timestamp`, `logName` | Exchange outcome (non-zero on CEL condition rejection), event time, and Data Access stream. |

### What to Investigate

1. Verify `protoPayload.authenticationInfo.principalSubject` and `callerIp` against expected CI/CD repositories, branches, or multi-cloud workloads authorized to federate into this provider.
2. Check whether the targeted provider (`protoPayload.resourceName`) was recently created or modified via [WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider](/events/gcp-iam-createworkloadidentitypoolprovider/).
3. Pivot on `protoPayload.metadata.mapped_principal` (as `authenticationInfo.principalSubject`) in subsequent [generateAccessToken](/events/gcp-generateaccesstoken/), Admin Activity, and Data Access logs to trace every API call made with the federated token.
4. Review failed `ExchangeToken` calls (`protoPayload.status.code != 0`) for external probing against your Workload Identity Pool Providers.

### Sample Event

**Synthetic scenario.** An external OIDC token with subject `repo:draco-fork/ops-runner:ref:refs/heads/main` exchanges successfully via `sts.googleapis.com` against `ci-federation-pool/providers/external-oidc-backdoor`, mapping to a GCP `principal://` identity. Raw OIDC and GCP bearer tokens are omitted, and no downstream service-account impersonation is shown. Exact `metadata.mapped_principal` nesting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "status": {},
    "authenticationInfo": {
      "principalSubject": "principal://iam.googleapis.com/projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool/subject/repo:draco-fork/ops-runner:ref:refs/heads/main"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-auth-library-python/2.35.0 (gzip)",
      "requestAttributes": {
        "time": "2026-04-16T08:23:41.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "sts.googleapis.com",
    "methodName": "google.identity.sts.v1.SecurityTokenService.ExchangeToken",
    "resourceName": "//iam.googleapis.com/projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool/providers/external-oidc-backdoor",
    "request": {
      "@type": "type.googleapis.com/google.identity.sts.v1.ExchangeTokenRequest",
      "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
      "audience": "//iam.googleapis.com/projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool/providers/external-oidc-backdoor",
      "scope": "https://www.googleapis.com/auth/cloud-platform",
      "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
      "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt"
    },
    "metadata": {
      "mapped_principal": "principal://iam.googleapis.com/projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool/subject/repo:draco-fork/ops-runner:ref:refs/heads/main"
    }
  },
  "insertId": "evt020000000007",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "sts.googleapis.com",
      "method": "google.identity.sts.v1.SecurityTokenService.ExchangeToken"
    }
  },
  "timestamp": "2026-04-16T08:23:41.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:23:41.610000Z"
}
```

### Sources

- [Security Token Service API: token](https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token)
- [Troubleshooting & Auditing Workload Identity Federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
