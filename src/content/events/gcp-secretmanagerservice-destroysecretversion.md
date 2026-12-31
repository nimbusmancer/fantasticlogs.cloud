---
title: SecretManagerService.DestroySecretVersion
description: "Destroys or schedules delayed destruction of a single Secret Manager secret version."
tactics:
  - impact
techniques:
  - T1485
csp: GCP
service: GCP - Secret Manager
tags: ["GCP", "Secret Manager"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Secret Manager v1 SecretVersion.State REST reference & delayed-destruction docs; MITRE ATT&CK v19.1). Sample is synthetic; exact DestroySecretVersion response fields await lab capture."
---

### Event

`google.cloud.secretmanager.v1.SecretManagerService.DestroySecretVersion` destroys the cryptographic payload of a single Secret Manager secret version while leaving the parent secret resource and other versions intact. Without a configured `versionDestroyTtl`, destruction is immediate and irreversible (`state: DESTROYED` with `destroyTime` populated); when delayed destruction (`versionDestroyTtl`) is configured on the parent secret, `DestroySecretVersion` transitions the version to `state: DISABLED` and populates `scheduledDestroyTime` (valid `SecretVersion.State` values are only `ENABLED`, `DISABLED`, `DESTROYED`, and `STATE_UNSPECIFIED`—there is no `DESTROY_SCHEDULED` state), allowing recovery via `EnableSecretVersion` before `scheduledDestroyTime` elapses.

### Security Context

Unauthorized destruction of active secret versions disrupts dependent workloads and prevents rollback to prior credentials (`T1485`). Destroying a version never erases historical Cloud Audit Logs or revokes the underlying credential on target systems. Routine secret rotation and decommission scripts also destroy retired versions.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: secretmanager.googleapis.com` and `protoPayload.methodName: google.cloud.secretmanager.v1.SecretManagerService.DestroySecretVersion`. Admin Activity logs are always enabled in `_Required`. Inspect `protoPayload.response.state` and `destroyTime` / `scheduledDestroyTime` to determine whether recovery is still possible.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity destroying the secret version. |
| `protoPayload.resourceName`, `protoPayload.request.name` | Target secret and specific version number (`versions/2`). |
| `protoPayload.response.state`, `protoPayload.response.destroyTime`, `protoPayload.response.scheduledDestroyTime` | Immediate destruction emits `state: "DESTROYED"` with `destroyTime`; delayed destruction (`versionDestroyTtl`) emits `state: "DISABLED"` with `scheduledDestroyTime` populated (do not filter on a nonexistent `"DESTROY_SCHEDULED"` state). |
| `protoPayload.request.etag` | Optional concurrency control etag supplied on the request. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `secretmanager.versions.destroy` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.project_id`, `timestamp`, `logName`, `insertId` | Project ID, destruction time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and check `protoPayload.response.state` and `protoPayload.response.scheduledDestroyTime`: if `state == "DISABLED"` with `scheduledDestroyTime` populated, evaluate immediately whether to cancel delayed destruction via `EnableSecretVersion` before the deadline.
2. Verify whether the destroyed version was the active production version (or a pinned version referenced by workloads) and compare actor and timing with approved rotation schedules.
3. Search prior Data Access logs for [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/) and nearby Admin Activity logs for [secretmanager.secrets.delete](/events/gcp-secretmanager-secrets-delete/) by the same principal.
4. Check application logs for `FAILED_PRECONDITION` errors when fetching the destroyed version, and rotate credentials on downstream systems if prior unauthorized reads occurred.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` immediately destroys version `2` of `bowtruckle-prod-db-master-pass` (`state: DESTROYED`, assuming no `versionDestroyTtl`). Neither prior reads nor the state of other versions (`1`, `3`) is shown. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.secrets.versions.destroy invocation-id/90000000000000000000010000000011 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:36:42.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "secretmanager.googleapis.com",
    "methodName": "google.cloud.secretmanager.v1.SecretManagerService.DestroySecretVersion",
    "authorizationInfo": [
      {
        "resource": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/2",
        "permission": "secretmanager.versions.destroy",
        "granted": true,
        "resourceAttributes": {
          "service": "secretmanager.googleapis.com",
          "name": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/2",
          "type": "secretmanager.googleapis.com/SecretVersion"
        }
      }
    ],
    "resourceName": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/2",
    "request": {
      "@type": "type.googleapis.com/google.cloud.secretmanager.v1.DestroySecretVersionRequest",
      "name": "projects/fantasticlogs-prod/secrets/bowtruckle-prod-db-master-pass/versions/2",
      "etag": "synthetic-before"
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.secretmanager.v1.SecretVersion",
      "name": "projects/555123456789/secrets/bowtruckle-prod-db-master-pass/versions/2",
      "state": "DESTROYED",
      "createTime": "2026-03-12T09:14:32.123456789Z",
      "destroyTime": "2026-04-15T17:36:42.321987Z",
      "etag": "synthetic-after"
    }
  },
  "insertId": "evt010000000011",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.secretmanager.v1.SecretManagerService.DestroySecretVersion",
      "service": "secretmanager.googleapis.com"
    }
  },
  "timestamp": "2026-04-15T17:36:42.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T17:36:42.821987Z"
}
```

### Sources

- [Secret Manager: Destroy a Secret Version](https://docs.cloud.google.com/secret-manager/docs/destroy-secret-version)
- [Secret Manager: Delayed Destruction of Secret Versions](https://docs.cloud.google.com/secret-manager/docs/delay-destruction-of-secret-versions)
- [Secret Manager Audit Logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
