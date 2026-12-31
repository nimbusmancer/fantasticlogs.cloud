---
title: bigquery.tables.setIamPolicy
description: "Modifies IAM access bindings on a Google BigQuery table or view, enabling direct cross-project or public data sharing."
tactics:
  - exfiltration
techniques:
  - T1537
csp: GCP
service: GCP - BigQuery
tags: ["GCP", "BigQuery"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud BigQuery access control & Audit Logging reference; MITRE ATT&CK v19.1). Sample is synthetic; BigQuery google.iam.v1.IAMPolicy.SetIamPolicy bindingDeltas vs. dataset.patch ACL serialization awaits lab capture."
---

### Event

Sets or updates resource-level IAM bindings directly on a BigQuery table (`protoPayload.serviceName: bigquery.googleapis.com`, `protoPayload.methodName: google.iam.v1.IAMPolicy.SetIamPolicy`), granting roles such as `roles/bigquery.dataViewer` or `roles/bigquery.dataOwner` to an external Google account, external-project service account, or `allUsers`/`allAuthenticatedUsers`. Companion dataset-level sharing uses `google.cloud.bigquery.v2.DatasetService.PatchDataset` / `UpdateDataset` (modifying the dataset's `access[]` ACL array) rather than `SetIamPolicy`.

### Security Context

Sharing a sensitive BigQuery table or dataset directly with an external Google identity lets an attacker query and export terabytes of warehouse data from their own external GCP project (`T1537`)—requiring zero `bigquery.jobs.insert` export jobs inside the victim project. Because resource-level table bindings do not appear in project IAM policy diffs, they also provide stealthy ongoing external data access. Analytics teams occasionally share specific views with business partners, so alert on `allUsers`, `allAuthenticatedUsers`, personal `@gmail.com` accounts, or external service accounts outside approved partner domains.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: bigquery.googleapis.com` and `protoPayload.methodName: google.iam.v1.IAMPolicy.SetIamPolicy` (also monitor `google.cloud.bigquery.v2.DatasetService.PatchDataset` and `UpdateDataset` for dataset-level `access[]` ACL changes).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Table-level IAM policy update (`google.iam.v1.IAMPolicy.SetIamPolicy` under `bigquery.googleapis.com`). |
| `protoPayload.resourceName` | Full path identifying the exposed BigQuery dataset and table (`projects/.../datasets/.../tables/...`). |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Added/removed `role` and `member` pairs (alert on external domains, `@gmail.com`, `allUsers`, or `dataViewer`/`dataOwner`). |
| `protoPayload.authenticationInfo.principalEmail` | Principal sharing the table; verify against approved data-governance workflows. |
| `protoPayload.requestMetadata.callerIp` | Source IP submitting the IAM change; correlate with `callerSuppliedUserAgent`. |
| `timestamp` | Start of external exposure window; correlate with BigQuery Data Access logs (`BigQueryAuditMetadata.TableDataRead`—enabled by default and cannot be disabled via IAM `AuditConfig`, requiring `roles/logging.privateLogViewer` to read in `_Default`). |

### What to Investigate

1. Inspect `bindingDeltas` / `request.policy.bindings` for external user emails, external project service accounts, `allUsers`, or `allAuthenticatedUsers`.
2. Check for companion dataset ACL edits (`DatasetService.PatchDataset` / `UpdateDataset`), [BigQuery query/extract jobs](/events/gcp-bigquery-jobs-insert/), and [Cloud KMS SetIamPolicy](/events/gcp-cloudkms-setiampolicy/) (if the table is CMEK-encrypted) or [VPC-SC perimeter weakening](/events/gcp-accesscontextmanager-updateserviceperimeter/).
3. Search always-on BigQuery Data Access logs (`cloudaudit.googleapis.com%2Fdata_access`, `protoPayload.serviceName="bigquery.googleapis.com"`) for modern `BigQueryAuditMetadata` (`TableDataRead` / `JobChange`) and Storage Read API `google.cloud.bigquery.storage.v1.BigQueryRead.CreateReadSession` reads against the shared table originating from external projects.
4. Revoke unauthorized bindings immediately and enforce `constraints/iam.allowedPolicyMemberDomains` via Organization Policy to block sharing outside trusted domains.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` grants `roles/bigquery.dataViewer` on table `prod_analytics.customer_pii` to an external Gmail address (`draco.malfoy.ext@gmail.com`). Exact `serviceData.policyDelta` formatting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "bq/2.1.12 python/3.12.7 Linux/6.8.0-1015-gcp (gzip)",
      "requestAttributes": {
        "time": "2026-04-16T10:28:11.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "bigquery.googleapis.com",
    "methodName": "google.iam.v1.IAMPolicy.SetIamPolicy",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/datasets/prod_analytics/tables/customer_pii",
        "permission": "bigquery.tables.setIamPolicy",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/datasets/prod_analytics/tables/customer_pii",
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "bindingDeltas": [
          {
            "action": "ADD",
            "role": "roles/bigquery.dataViewer",
            "member": "user:draco.malfoy.ext@gmail.com"
          }
        ]
      }
    },
    "status": {}
  },
  "insertId": "evt030000000009",
  "resource": {
    "type": "bigquery_dataset",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "dataset_id": "prod_analytics"
    }
  },
  "timestamp": "2026-04-16T10:28:11.340000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:28:11.910000Z"
}
```

### Sources

- [Google BigQuery: Access control with IAM](https://cloud.google.com/bigquery/docs/access-control)
- [BigQuery Audit Logging](https://cloud.google.com/bigquery/docs/reference/auditlogs)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
