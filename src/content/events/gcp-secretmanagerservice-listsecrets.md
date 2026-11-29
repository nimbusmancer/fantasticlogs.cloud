---
title: SecretManagerService.ListSecrets
description: "Enumerates Secret Manager secret names and metadata within a GCP project or location."
tactics:
  - discovery
techniques:
  - T1526
csp: GCP
service: GCP - Secret Manager
tags: ["GCP", "Secret Manager"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact ListSecrets ADMIN_READ audit fields await lab capture."
---

### Event

`google.cloud.secretmanager.v1.SecretManagerService.ListSecrets` enumerates all Secret Manager secret resource names, labels, and replication metadata inside a project (`projects/{project}`) or regional location (`projects/{project}/locations/{loc}`). Listing secrets returns metadata only — never secret payload values — and requires `secretmanager.secrets.list`.

### Security Context

Enumerating Secret Manager secrets is the standard reconnaissance precursor (`T1526`, GCP parity with AWS `secretsmanager:ListSecrets`) right before automated secret-harvesting loops calling [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/). Most application workloads read known secret names directly and never need to call `ListSecrets`, making `ListSecrets` from an application service account or external IP a high-signal anomaly.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: secretmanager.googleapis.com` and `protoPayload.methodName: google.cloud.secretmanager.v1.SecretManagerService.ListSecrets`. **Critical blind spot:** Secret Manager `ADMIN_READ` Data Access logs are **disabled by default** — enable both `ADMIN_READ` and `DATA_READ` for `secretmanager.googleapis.com` and hold `roles/logging.privateLogViewer` to inspect `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity enumerating Secret Manager secrets (high alert for application service accounts or external callers). |
| `protoPayload.request.parent`, `protoPayload.resourceName` | Target project or regional Secret Manager location. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `secretmanager.secrets.list` permission and any denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client string (`gcloud.secrets.list`, recon scripts). |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, enumeration time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Compare `principalEmail` and `callerIp` against authorized secret administrators, Terraform runs, or Cloud Console operators; flag application workloads listing all secrets.
2. Search immediately after `timestamp` for bursts of [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/) calls from the same principal, delegated identity, or source IP.
3. Check for broader multi-service discovery from the same caller: [AssetService.SearchAllIamPolicies](/events/gcp-cloudasset-searchalliampolicies/), [google.iam.admin.v1.ListServiceAccounts](/events/gcp-iam-listserviceaccounts/), [storage.buckets.list](/events/gcp-storage-buckets-list/), and [compute.instances.list](/events/gcp-compute-instances-list/).
4. Review whether `roles/secretmanager.viewer` or project-wide `roles/viewer` unnecessarily exposes secret inventory to workload identities.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` enumerates all secrets in `projects/fantasticlogs-prod` via `gcloud secrets list`. Secret payloads are not returned by `ListSecrets`, and no follow-on `AccessSecretVersion` calls are shown here. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.secrets.list invocation-id/90000000000000000000020000000003 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:08:44.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "secretmanager.googleapis.com",
    "methodName": "google.cloud.secretmanager.v1.SecretManagerService.ListSecrets",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "secretmanager.secrets.list",
        "granted": true,
        "resourceAttributes": {
          "service": "secretmanager.googleapis.com",
          "name": "projects/fantasticlogs-prod",
          "type": "secretmanager.googleapis.com/Project"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod",
    "request": {
      "@type": "type.googleapis.com/google.cloud.secretmanager.v1.ListSecretsRequest",
      "parent": "projects/fantasticlogs-prod"
    }
  },
  "insertId": "evt020000000003",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "secretmanager.googleapis.com",
      "method": "google.cloud.secretmanager.v1.SecretManagerService.ListSecrets"
    }
  },
  "timestamp": "2026-04-16T08:08:44.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:08:44.610000Z"
}
```

### Sources

- [Secret Manager API: projects.secrets.list](https://docs.cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets/list)
- [Secret Manager Audit Logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging)
- [MITRE ATT&CK T1526](https://attack.mitre.org/techniques/T1526/)
