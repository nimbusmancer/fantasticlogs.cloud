---
title: google.iam.admin.v1.ListServiceAccounts
description: "Enumerates all service accounts in a Google Cloud project."
tactics:
  - discovery
techniques:
  - T1087.004
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact ListServiceAccounts ADMIN_READ audit fields await lab capture."
---

### Event

`google.iam.admin.v1.ListServiceAccounts` returns every service account email, display name, unique ID, and disabled status within a target project (`request.name: projects/{project}`). It is one of the first enumeration calls executed after initial compromise to identify privileged service accounts suitable for impersonation, key creation, or `actAs` attachment.

### Security Context

Service account enumeration is a core cloud account-discovery signal (`T1087.004`). Because GCP workloads rely heavily on service accounts rather than human accounts, listing service accounts across one or more projects commonly precedes [generateAccessToken](/events/gcp-generateaccesstoken/), [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), or [storage.hmacKeys.create](/events/gcp-storage-hmackeys-create/). Terraform, Cloud Console views, and inventory tooling call this API routinely, so focus on anomalous principals, external IPs, and multi-project sweeps.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.ListServiceAccounts`. **Critical blind spot:** `iam.googleapis.com` `ADMIN_READ` Data Access logs are **disabled by default** — enable `ADMIN_READ` for `iam.googleapis.com` and hold `roles/logging.privateLogViewer` to inspect `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity enumerating project service accounts. |
| `protoPayload.request.name`, `protoPayload.resourceName` | Target GCP project (`projects/{project}`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.list` permission and any denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client string (`gcloud.iam.service-accounts.list`, Python/Go scripts). |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, discovery time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm whether the caller (`principalEmail`) normally enumerates IAM resources or if a workload service account is suddenly listing other service accounts in the project.
2. Check for multi-project bursts of `ListServiceAccounts` paired with [AssetService.SearchAllIamPolicies](/events/gcp-cloudasset-searchalliampolicies/), [SecretManagerService.ListSecrets](/events/gcp-secretmanagerservice-listsecrets/), [storage.buckets.list](/events/gcp-storage-buckets-list/), and [compute.instances.list](/events/gcp-compute-instances-list/).
3. Pivot immediately forward from `timestamp` for impersonation or credential abuse: [generateAccessToken](/events/gcp-generateaccesstoken/), [iam.serviceAccounts.signJwt](/events/gcp-iam-serviceaccounts-signjwt/), [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), or [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/).
4. Review failed `PERMISSION_DENIED` (`protoPayload.status.code: 7`) attempts across projects as evidence of blind IAM probing.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` enumerates all service accounts in `projects/fantasticlogs-prod` via `gcloud iam service-accounts list`. Returned account lists are omitted from the audit log, and no follow-on impersonation is shown. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.list invocation-id/90000000000000000000020000000002 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:06:19.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.ListServiceAccounts",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "iam.serviceAccounts.list",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/fantasticlogs-prod",
          "type": "iam.googleapis.com/Project"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.ListServiceAccountsRequest",
      "name": "projects/fantasticlogs-prod"
    }
  },
  "insertId": "evt020000000002",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "iam.googleapis.com",
      "method": "google.iam.admin.v1.ListServiceAccounts"
    }
  },
  "timestamp": "2026-04-16T08:06:19.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:06:19.610000Z"
}
```

### Sources

- [IAM API: projects.serviceAccounts.list](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/list)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1087.004](https://attack.mitre.org/techniques/T1087/004/)
