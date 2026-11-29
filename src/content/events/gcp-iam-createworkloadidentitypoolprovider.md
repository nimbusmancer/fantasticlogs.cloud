---
title: WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider
description: "Creates an external OIDC, AWS, or SAML Workload Identity Federation provider in GCP IAM."
tactics:
  - defense-impairment
  - persistence
  - privilege-escalation
techniques:
  - T1484.002
  - T1556
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact WorkloadIdentityPoolProviders methodName version and LRO fields await lab capture."
---

### Event

`CreateWorkloadIdentityPoolProvider` (`iam.googleapis.com`, logged under `google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider` or `google.iam.admin.v1.WorkloadIdentityPoolProviders.CreateWorkloadIdentityPoolProvider`) registers an external identity provider (OIDC such as GitHub Actions/Okta, AWS account, or SAML) inside a GCP Workload Identity Pool. Once paired with an IAM binding granting `roles/iam.workloadIdentityUser` on a service account (via [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/)), external tokens matching `attributeMapping` and `attributeCondition` can exchange for GCP credentials via [SecurityTokenService.ExchangeToken](/events/gcp-sts-exchangetoken/).

### Security Context

Registering an attacker-controlled OIDC issuer, rogue AWS account, or overly permissive `attributeCondition` (for example, omitting repository/organization restrictions on GitHub OIDC) creates keyless, persistent cross-cloud federation backdoors (`T1484.002`, `T1556`) that completely bypass `constraints/iam.disableServiceAccountKeyCreation` (GCP parity with AWS `iam:CreateOpenIDConnectProvider`). Creating a provider alone grants zero permissions until federated `principal://` or `principalSet://` subjects are bound to IAM roles or service accounts.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName` ending in `CreateWorkloadIdentityPoolProvider` (monitor `UpdateWorkloadIdentityPoolProvider` as well, since weakening `attributeCondition` on an existing provider carries identical risk). Admin Activity logs are always enabled in `_Required`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity registering the external federation provider. |
| `protoPayload.resourceName`, `protoPayload.request.parent` | Target Workload Identity Pool and new provider resource path. |
| `protoPayload.request.workloadIdentityPoolProvider.oidc.issuerUri` | External OIDC issuer URL (or `.aws.accountId` for AWS federation) — verify issuer ownership. |
| `protoPayload.request.workloadIdentityPoolProvider.attributeMapping`, `protoPayload.request.workloadIdentityPoolProvider.attributeCondition` | CEL claim-mapping rules and access conditions — missing or overly broad `attributeCondition` on shared issuers like GitHub Actions permits external takeover. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.workloadIdentityPoolProviders.create` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify `issuerUri` (or AWS `accountId`) and `attributeCondition` against approved CI/CD or cross-cloud federation architectures.
2. Flag missing or loose `attributeCondition` rules on multi-tenant issuers (such as `https://token.actions.githubusercontent.com` without `assertion.repository_owner=='your-org'`).
3. Search after `timestamp` for [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/) or [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/) binding `principalSet://iam.googleapis.com/...` to service accounts or project roles.
4. Monitor [SecurityTokenService.ExchangeToken](/events/gcp-sts-exchangetoken/) (`sts.googleapis.com`) for external tokens exchanging through the new provider, and check `constraints/iam.workloadIdentityPoolProviders` org policy enforcement.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` registers an OIDC Workload Identity Pool Provider pointing to an unapproved issuer (`https://oidc.draco-external-666.example`) with no `attributeCondition` restriction. Neither IAM bindings nor federated token exchanges are shown in this record alone. Exact method version prefix and LRO response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.workload-identity-pools.providers.create-oidc invocation-id/90000000000000000000020000000006 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:19:11.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.WorkloadIdentityPoolProviders.CreateWorkloadIdentityPoolProvider",
    "authorizationInfo": [
      {
        "resource": "projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool",
        "permission": "iam.workloadIdentityPoolProviders.create",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool/providers/external-oidc-backdoor",
    "request": {
      "@type": "type.googleapis.com/google.iam.v1.CreateWorkloadIdentityPoolProviderRequest",
      "parent": "projects/555123456789/locations/global/workloadIdentityPools/ci-federation-pool",
      "workloadIdentityPoolProviderId": "external-oidc-backdoor",
      "workloadIdentityPoolProvider": {
        "displayName": "External OIDC Provider",
        "attributeMapping": {
          "google.subject": "assertion.sub"
        },
        "oidc": {
          "issuerUri": "https://oidc.draco-external-666.example"
        }
      }
    }
  },
  "insertId": "evt020000000006",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "iam.googleapis.com",
      "method": "google.iam.admin.v1.WorkloadIdentityPoolProviders.CreateWorkloadIdentityPoolProvider"
    }
  },
  "timestamp": "2026-04-16T08:19:11.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T08:19:11.610000Z"
}
```

### Sources

- [IAM: Workload Identity Federation Overview](https://docs.cloud.google.com/iam/docs/workload-identity-federation)
- [IAM: Restricting Workload Identity Pool Providers](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
