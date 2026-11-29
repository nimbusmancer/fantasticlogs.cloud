---
title: cloudsql.instances.export
description: "Starts an asynchronous Cloud SQL database export to a Cloud Storage bucket."
tactics:
  - exfiltration
  - collection
techniques:
  - T1537
  - T1213.006
csp: GCP
service: GCP - Cloud SQL
tags: ["GCP", "Cloud SQL"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; v1beta4 vs v1 Cloud SQL audit payload wrappers await lab capture."
---

### Event

`cloudsql.instances.export` initiates an asynchronous server-side export of Cloud SQL databases (`SQL`, `CSV`, `BAK`, or `TDE`) into a Cloud Storage object URI. The caller must hold `cloudsql.instances.export` on the instance, and the Cloud SQL instance's own Google-managed service account must hold object-write permissions (`roles/storage.objectCreator`) on the target Cloud Storage bucket. Selecting specific databases in a MySQL SQL export does not guarantee a complete instance dump.

### Security Context

An unauthorized Cloud SQL export lets an attacker collect database contents without directly connecting to the SQL port (`T1213.006`) and, when directed to an attacker-controlled external Cloud Storage bucket, transfer data to another cloud account (`T1537`). Because it requires both Cloud SQL IAM authorization and destination bucket write access for the instance service account, it is a separately authorized server-side data path rather than an unconditional IAM or network bypass. Legitimate backups, migrations, and analytics feeds invoke the same operation.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: cloudsql.googleapis.com` and `protoPayload.methodName: cloudsql.instances.export`. **Critical blind spot:** unlike Admin Activity or BigQuery logs, Cloud SQL `DATA_READ` Data Access logs are **disabled by default** — you must explicitly enable `DATA_READ` for `cloudsql.googleapis.com` in IAM Audit Log configuration, and analysts need `roles/logging.privateLogViewer` to read them in `_Default`. This is a long-running operation (LRO); correlate `operation.first: true` with the completion record (`operation.last: true` / `DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Calling identity (and inspect `serviceAccountDelegationInfo` if impersonated via [GenerateAccessToken](/events/gcp-generateaccesstoken/)). |
| `protoPayload.resourceName` | Source Cloud SQL instance (`projects/{project}/instances/{instance}`). |
| `protoPayload.request.body.exportContext.uri` | Destination Cloud Storage URI (`gs://bucket/path`); primary exfiltration pivot. |
| `protoPayload.request.body.exportContext.databases`, `protoPayload.request.body.exportContext.fileType`, `protoPayload.request.body.exportContext.offload` | Targeted databases, dump format (`SQL`/`CSV`/`BAK`), and whether serverless offload was requested. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `cloudsql.instances.export` permission and immediate request error status. |
| `operation.id`, `operation.first`, `protoPayload.response.status` | Long-running operation correlation ID and initial `PENDING` state (must correlate to `DONE`). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and client string. |
| `timestamp`, `logName` | Export start time and Data Access audit stream. |

### What to Investigate

1. Confirm the export succeeded by correlating `operation.id` through the completion record (`operation.last: true` / `DONE`) and checking for Cloud SQL operation errors; `PENDING` does not prove data was written.
2. Inspect `exportContext.uri`, `databases`, and `fileType`, and verify who owns the destination Cloud Storage bucket (internal project vs. external account) and whether VPC Service Controls applied.
3. Review the Cloud SQL instance's service account permissions on the target bucket and check companion [cloudsql.instances.update](/events/gcp-cloudsql-instances-update/) (firewall opening), [cloudsql.backupRuns.delete](/events/gcp-cloudsql-backupruns-delete/), or prior [storage.setIamPermissions](/events/gcp-storage-setiampermissions/) grants.
4. Trace `principalEmail` and `serviceAccountDelegationInfo` back to approved backup schedules or upstream impersonation ([GenerateAccessToken](/events/gcp-generateaccesstoken/)).

### Sample Event

**Synthetic scenario.** `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com` (delegated from `draco@fantasticlogs.cloud`) starts a `PENDING` SQL export of `customers` and `billing` from `niffler-archive-mysql` to `gs://draco-exfil-bucket-666/`. Neither export completion nor destination bucket ownership is proven by this start record alone. Exact `v1beta4` vs. `v1` protobuf wrappers remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "status": {},
    "authenticationInfo": {
      "principalEmail": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "principalSubject": "serviceAccount:occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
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
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.sql.export.sql invocation-id/90000000000000000000001111101001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T17:09:42.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudsql.googleapis.com",
    "methodName": "cloudsql.instances.export",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/instances/niffler-archive-mysql",
        "permission": "cloudsql.instances.export",
        "granted": true,
        "resourceAttributes": {
          "service": "cloudsql.googleapis.com",
          "name": "projects/fantasticlogs-prod/instances/niffler-archive-mysql",
          "type": "sqladmin.googleapis.com/Instance"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/instances/niffler-archive-mysql",
    "request": {
      "@type": "type.googleapis.com/google.cloud.sql.v1beta4.SqlInstancesExportRequest",
      "project": "fantasticlogs-prod",
      "instance": "niffler-archive-mysql",
      "body": {
        "exportContext": {
          "kind": "sql#exportContext",
          "fileType": "SQL",
          "uri": "gs://draco-exfil-bucket-666/cloudsql-dump/niffler-archive-2026-04-15.sql.gz",
          "databases": [
            "customers",
            "billing"
          ],
          "offload": false
        }
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.sql.v1beta4.Operation",
      "kind": "sql#operation",
      "name": "operation-1776272982-export-001111101001",
      "operationType": "EXPORT",
      "status": "PENDING",
      "insertTime": "2026-04-15T17:09:42.300000000Z",
      "targetId": "niffler-archive-mysql",
      "targetProject": "fantasticlogs-prod",
      "targetLink": "https://sqladmin.googleapis.com/sql/v1beta4/projects/fantasticlogs-prod/instances/niffler-archive-mysql",
      "selfLink": "https://sqladmin.googleapis.com/sql/v1beta4/projects/fantasticlogs-prod/operations/operation-1776272982-export-001111101001"
    }
  },
  "insertId": "evt001111101001",
  "resource": {
    "type": "cloudsql_database",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "database_id": "fantasticlogs-prod:niffler-archive-mysql",
      "region": "us-central1"
    }
  },
  "timestamp": "2026-04-15T17:09:42.350000000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "operation": {
    "id": "operation-1776272982-export-001111101001",
    "producer": "cloudsql.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-15T17:09:42.567890123Z"
}
```

### Sources

- [Cloud SQL: Export Data in SQL Format](https://docs.cloud.google.com/sql/docs/mysql/import-export/import-export-sql)
- [Cloud SQL Audit Logging](https://docs.cloud.google.com/sql/docs/mysql/audit-logging)
- [Configure Data Access Audit Logs](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
