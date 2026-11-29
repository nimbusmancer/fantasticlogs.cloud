---
title: secretmanager.secrets.delete
description: "Irreversibly deletes a Secret Manager secret resource and all of its versions."
tactics:
  - impact
techniques:
  - T1485
csp: GCP
service: GCP - Secret Manager
tags: ["GCP", "Secret Manager"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact DeleteSecret audit fields await lab capture."
---

### Event

`google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret` immediately and irreversibly deletes a Secret Manager secret resource along with **all** of its versions and IAM policy. Note that Secret Manager's delayed-destruction feature (`versionDestroyTtl`) protects individual versions during [SecretManagerService.DestroySecretVersion](/events/gcp-secretmanagerservice-destroysecretversion/), not whole-secret deletion via `DeleteSecret`.

### Security Context

Unauthorized deletion of production database passwords, API tokens, or signing keys causes immediate service disruption when applications fetch the secret and receive `NOT_FOUND` (`T1485`). Attackers sometimes delete secrets after harvesting them to impede recovery or disrupt responders. Deletion does not revoke or rotate the underlying credential on target systems, nor does it erase prior audit logs.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: secretmanager.googleapis.com` and `protoPayload.methodName: google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret`. Admin Activity logs are always enabled in `_Required`. Check `protoPayload.status` for failures and compare with Data Access reads prior to deletion.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity permanently deleting the secret resource. |
| `protoPayload.resourceName`, `protoPayload.request.name` | Deleted secret path (`projects/{project}/secrets/{secret}` or regional `locations/{loc}/secrets/{secret}`). |
| `protoPayload.request.etag` | Optional concurrency control etag supplied on deletion. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `secretmanager.secrets.delete` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify caller, deleted secret, and timing against approved secret decommissioning or Terraform teardown.
2. Search Data Access logs **before** `timestamp` for [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/) by the same caller or IP — read-then-delete indicates credential theft followed by sabotage, requiring credential rotation on the downstream service.
3. Check for companion destructive calls ([SecretManagerService.DestroySecretVersion](/events/gcp-secretmanagerservice-destroysecretversion/), [storage.buckets.delete](/events/gcp-storage-buckets-delete/), [google.iam.admin.v1.DeleteServiceAccount](/events/gcp-google-iam-admin-v1-deleteserviceaccount/)).
4. Identify dependent workloads encountering `NOT_FOUND` errors and coordinate recovery from backup vaults or credential regeneration.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` permanently deletes `bowtruckle-prod-db-master-pass` from `fantasticlogs-prod`. Neither the secret's value, prior reads, nor actual application outage is shown in this record alone. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.secrets.delete invocation-id/90000000000000000000010000000001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:39:51.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "secretmanager.googleapis.com",
    "methodName": "google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/secrets/bowtruckle-prod-db-master-pass",
        "permission": "secretmanager.secrets.delete",
        "granted": true,
        "resourceAttributes": {
          "service": "secretmanager.googleapis.com",
          "name": "projects/fantasticlogs-prod/secrets/bowtruckle-prod-db-master-pass",
          "type": "secretmanager.googleapis.com/Secret"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/secrets/bowtruckle-prod-db-master-pass",
    "request": {
      "@type": "type.googleapis.com/google.cloud.secretmanager.v1.DeleteSecretRequest",
      "name": "projects/fantasticlogs-prod/secrets/bowtruckle-prod-db-master-pass",
      "etag": "synthetic-before"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt010000000001",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret",
      "service": "secretmanager.googleapis.com"
    }
  },
  "timestamp": "2026-04-15T17:39:51.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T17:39:51.821987Z"
}
```

### Sources

- [Secret Manager: Delete Secrets](https://docs.cloud.google.com/secret-manager/docs/delete-secrets)
- [Secret Manager: Delayed Destruction of Secret Versions](https://docs.cloud.google.com/secret-manager/docs/delay-destruction-of-secret-versions)
- [Secret Manager Audit Logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
