---
title: AssetService.SearchAllIamPolicies
description: "Searches all IAM allow policies across a GCP project, folder, or organization via Cloud Asset Inventory."
tactics:
  - discovery
techniques:
  - T1087.004
  - T1069.003
csp: GCP
service: GCP - Cloud Asset Inventory
tags: ["GCP", "Cloud Asset Inventory"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact AssetService.SearchAllIamPolicies audit fields await lab capture."
---

### Event

`google.cloud.asset.v1.AssetService.SearchAllIamPolicies` queries Cloud Asset Inventory to return every IAM allow policy matching a scope (`projects/*`, `folders/*`, or `organizations/*`) and optional query expression in a single paginated API call (its companion `SearchAllResources` enumerates all cloud resources in the same scope). It is GCP's direct equivalent of AWS `iam:GetAccountAuthorizationDetails`.

### Security Context

Running `SearchAllIamPolicies` at folder or organization scope lets an attacker map every user, group, service account, custom role, and privilege-escalation path (`roles/owner`, `serviceAccountTokenCreator`, `actAs`) across hundreds of projects in seconds (`T1087.004`, `T1069.003`). CSPM scanners, Terraform drift checks, and security teams also invoke this API, so anomalous callers, external IPs, or queries filtering for `roles/owner` / `serviceAccountTokenCreator` warrant immediate review.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: cloudasset.googleapis.com` and `protoPayload.methodName: google.cloud.asset.v1.AssetService.SearchAllIamPolicies` (and monitor `google.cloud.asset.v1.AssetService.SearchAllResources` alongside it). **Critical blind spot:** Cloud Asset Inventory `ADMIN_READ` Data Access logs are **disabled by default** — enable `ADMIN_READ` for `cloudasset.googleapis.com` at the organization or project level and hold `roles/logging.privateLogViewer` to inspect `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity executing the IAM policy inventory search. |
| `protoPayload.request.scope`, `protoPayload.resourceName` | Enumeration blast radius (`organizations/{org}`, `folders/{folder}`, or `projects/{project}`). |
| `protoPayload.request.query` | Filter expression (watch for searches targeting `roles/owner`, `serviceAccountTokenCreator`, or specific principals). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `cloudasset.assets.searchAllIamPolicies` permission and any denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client (`gcloud.asset.search-all-iam-policies`, Python/Go recon scripts). |
| `timestamp`, `logName`, `insertId` | Recon time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify whether `principalEmail` belongs to an authorized CSPM scanner, security auditor, or IAM governance pipeline — unexpected human or workload service accounts querying `organizations/*` scope are high-signal recon.
2. Inspect `protoPayload.request.query` and check for parallel `SearchAllResources`, [ListServiceAccounts](/events/gcp-iam-listserviceaccounts/), or [SecretManagerService.ListSecrets](/events/gcp-secretmanagerservice-listsecrets/) calls from the same principal or IP.
3. Search after `timestamp` for exploitation of discovered escalation paths: [generateAccessToken](/events/gcp-generateaccesstoken/), [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), or [google.iam.admin.v1.SetIAMPolicy](/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy/).
4. Verify why the caller holds `roles/cloudasset.viewer` at organization or folder scope and apply least privilege where unnecessary.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` queries `SearchAllIamPolicies` across `organizations/555123456789` filtering for `policy:roles/iam.serviceAccountTokenCreator` to locate impersonable service accounts. Returned IAM policies are not included in Cloud Audit Logs, and no follow-on escalation is shown here. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.asset.search-all-iam-policies invocation-id/90000000000000000000020000000001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:04:12.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudasset.googleapis.com",
    "methodName": "google.cloud.asset.v1.AssetService.SearchAllIamPolicies",
    "authorizationInfo": [
      {
        "resource": "organizations/555123456789",
        "permission": "cloudasset.assets.searchAllIamPolicies",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "organizations/555123456789",
    "request": {
      "@type": "type.googleapis.com/google.cloud.asset.v1.SearchAllIamPoliciesRequest",
      "scope": "organizations/555123456789",
      "query": "policy:roles/iam.serviceAccountTokenCreator",
      "pageSize": 500
    }
  },
  "insertId": "evt020000000001",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "service": "cloudasset.googleapis.com",
      "method": "google.cloud.asset.v1.AssetService.SearchAllIamPolicies"
    }
  },
  "timestamp": "2026-04-16T08:04:12.310000Z",
  "severity": "INFO",
  "logName": "organizations/555123456789/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:04:12.610000Z"
}
```

### Sources

- [Cloud Asset Inventory: Searching IAM Policies](https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies)
- [Cloud Asset Inventory Audit Logging](https://docs.cloud.google.com/asset-inventory/docs/audit-logging)
- [MITRE ATT&CK T1087.004](https://attack.mitre.org/techniques/T1087/004/)
- [MITRE ATT&CK T1069.003](https://attack.mitre.org/techniques/T1069/003/)
