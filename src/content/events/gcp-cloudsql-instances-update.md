---
title: cloudsql.instances.update
description: "Modifies a Google Cloud SQL instance configuration, including opening authorizedNetworks to 0.0.0.0/0, enabling public IP, or disabling requireSsl."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: GCP
service: GCP - Cloud SQL
tags: ["GCP", "Cloud SQL", "Firewall"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud SQL Audit Logging & Admin API docs; MITRE ATT&CK v19.1). Sample is synthetic; cloudsql.instances.update LRO and ipConfiguration request nesting await lab capture."
---

### Event

Updates settings on a Google Cloud SQL (PostgreSQL, MySQL, or SQL Server) instance (`cloudsql.instances.update` or `cloudsql.instances.patch`), including adding `0.0.0.0/0` or attacker IPs to `settings.ipConfiguration.authorizedNetworks[]`, enabling `ipv4Enabled: true` (public IP), weakening TLS (`requireSsl: false` / `sslMode: ALLOW_UNENCRYPTED_AND_ENCRYPTED`), or disabling automated backups (`backupConfiguration.enabled: false`).

### Security Context

Exposing a Cloud SQL database to `0.0.0.0/0` or an external IP address while weakening SSL (`T1686.001`) achieves full 3-cloud managed-database firewall parity alongside AWS RDS `ModifyDBInstance` and Azure SQL `firewallRules/write`. Attackers holding `roles/cloudsql.admin` or `roles/editor` can open public network access, reset a database user password (`cloudsql.users.update`), and directly dump production tables over the internet without using Cloud SQL Auth Proxy or a VPC bastion. Routine Cloud SQL maintenance patches also call `instances.update`/`patch`, so alert specifically on `authorizedNetworks` adding `0.0.0.0/0` or unfamiliar external CIDRs, `ipv4Enabled: true`, `requireSsl: false`, or `backupConfiguration.enabled: false`.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudsql.googleapis.com` and `protoPayload.methodName: cloudsql.instances.update` (monitor `cloudsql.instances.patch` as well). **LRO two-entry behavior:** `cloudsql.instances.update` and `cloudsql.instances.patch` are Long-Running Operations that emit two Admin Activity records sharing `operation.id` (`operation.producer: "cloudsql.googleapis.com"`)—a start record (`operation.first: true`, carrying `protoPayload.request`) and a completion record (`operation.last: true`, reporting final success or asynchronous rejections such as `constraints/sql.restrictPublicIp` / `constraints/sql.restrictAuthorizedNetworks`). Correlate both entries to avoid duplicate alerts and confirm the change actually applied.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Cloud SQL instance security/network edit (`cloudsql.instances.update`; also watch `cloudsql.instances.patch`). |
| `protoPayload.resourceName` | Target Cloud SQL instance (`projects/<project>/instances/<instance>`). |
| `protoPayload.request.body.settings.ipConfiguration` | Captures `ipv4Enabled`, `requireSsl`/`sslMode`, and `authorizedNetworks[]` (`value: "0.0.0.0/0"` is high priority) on the `operation.first: true` start record. |
| `operation.id`, `operation.first` | LRO correlation ID (`operation.producer: "cloudsql.googleapis.com"`); join to `operation.last: true` to confirm completion vs. Org Policy denial. |
| `protoPayload.authenticationInfo.principalEmail` | Principal modifying database network exposure; distinguish Terraform pipelines from interactive callers. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the change; check if this same IP was added to `authorizedNetworks`. |
| `timestamp` | Exact time public exposure began; pivot into Cloud SQL database audit logs (`pgaudit` / MySQL general log). |

### What to Investigate

1. Correlate `operation.id` to its `operation.last: true` completion record to confirm the change was not asynchronously rejected by Org Policy, then inspect `request.body.settings.ipConfiguration` for `0.0.0.0/0`, unfamiliar external CIDRs, `ipv4Enabled: true`, or `requireSsl: false`, and check `backupConfiguration.enabled` for ransomware prep.
2. Check for companion Cloud SQL abuse by the same caller: `cloudsql.users.update` / `cloudsql.users.insert` (password reset / backdoor DB user), [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/), and [cloudsql.backupRuns.delete](/events/gcp-cloudsql-backupruns-delete/).
3. Review database authentication and query logs (`resource.type="cloudsql_database"`) for external connections immediately after the firewall change.
4. Remove unauthorized `authorizedNetworks` entries, disable public IP where Private Service Connect / Private IP is available, and enforce the `constraints/sql.restrictPublicIp` and `constraints/sql.restrictAuthorizedNetworks` Organization Policies.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls the Cloud SQL Admin v1 `instances.update` API (`operation.first: true`) via a Python API client to update `prod-billing-pg` with public IPv4 enabled, `requireSsl: false`, and `0.0.0.0/0` added to `authorizedNetworks` (note: running `gcloud sql instances patch` instead logs `methodName: "cloudsql.instances.patch"` with a partial `ipConfiguration` body; completion appears in a paired `operation.last: true` record). Exact `request.body` nesting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-api-python-client/2.159.0 (gzip)",
      "requestAttributes": {
        "time": "2026-04-16T10:21:14.120000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudsql.googleapis.com",
    "methodName": "cloudsql.instances.update",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/instances/prod-billing-pg",
        "permission": "cloudsql.instances.update",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/instances/prod-billing-pg",
    "request": {
      "@type": "type.googleapis.com/google.cloud.sql.v1.SqlInstancesUpdateRequest",
      "instance": "prod-billing-pg",
      "project": "fantasticlogs-prod",
      "body": {
        "name": "prod-billing-pg",
        "settings": {
          "tier": "db-custom-4-16384",
          "ipConfiguration": {
            "ipv4Enabled": true,
            "requireSsl": false,
            "authorizedNetworks": [
              {
                "name": "temp-open-all",
                "value": "0.0.0.0/0"
              }
            ]
          }
        }
      }
    },
    "status": {}
  },
  "insertId": "evt030000000007",
  "resource": {
    "type": "cloudsql_database",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "region": "us-central1",
      "database_id": "fantasticlogs-prod:prod-billing-pg"
    }
  },
  "timestamp": "2026-04-16T10:21:14.380000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "90000000-0000-4000-8000-000300000007",
    "producer": "cloudsql.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:21:14.920000Z"
}
```

### Sources

- [Google Cloud SQL Admin API: instances.update](https://cloud.google.com/sql/docs/postgres/admin-api/rest/v1/instances/update)
- [Cloud SQL Audit Logging](https://cloud.google.com/sql/docs/postgres/audit-logging)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
