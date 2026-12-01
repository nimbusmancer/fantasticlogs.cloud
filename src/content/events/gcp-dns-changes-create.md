---
title: dns.changes.create
description: "Adds, updates, or deletes DNS resource record sets inside a Google Cloud DNS public or private managed zone."
tactics:
  - impact
  - credential-access
  - collection
techniques:
  - T1565
  - T1557
csp: GCP
service: GCP - Cloud DNS
tags: ["GCP", "Cloud DNS", "DNS"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; Cloud DNS dns.changes.create request.change serialization awaits lab capture."
---

### Event

Submits an atomic DNS transaction (`dns.changes.create`) adding (`change.additions[]`) or deleting (`change.deletions[]`) resource record sets (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`) in a Google Cloud DNS public or private managed zone (also monitor `dns.resourceRecordSets.create` / `patch` in modern API flows). Repointing an existing record via `changes.create` requires deleting the prior record set in `change.deletions[]` alongside the replacement in `change.additions[]` (otherwise Cloud DNS returns `409 Already Exists`).

### Security Context

Unauthorized Cloud DNS mutations enable traffic hijacking and AiTM credential interception (`T1557`), domain/data manipulation (`T1565`), subdomain takeover, email redirection (`MX`/`SPF`/`DKIM`), and fraudulent TLS certificate issuance via `_acme-challenge` DNS-01 TXT records—matching AWS Route 53 `ChangeResourceRecordSets`. External-DNS controllers and Terraform pipelines update Cloud DNS routinely, so focus alerts on `NS`/`MX`/`TXT` edits, corporate login/SSO subdomains, private-zone internal service hijacking, and interactive human callers.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: dns.googleapis.com` and `protoPayload.methodName: dns.changes.create` (also monitor `dns.resourceRecordSets.create` and `dns.resourceRecordSets.patch`). **Schema nuance:** Cloud Audit Logs nest record arrays under `protoPayload.request.change.additions[]` and `protoPayload.request.change.deletions[]` (not directly under `protoPayload.request`), and serialize the record-value array as singular `rrdata` rather than the REST API's plural `rrdatas`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Atomic Cloud DNS record mutation (`dns.changes.create`; also watch `dns.resourceRecordSets.patch`). |
| `protoPayload.resourceName` | Targeted Cloud DNS managed zone (`projects/<project>/managedZones/<zone>`). |
| `protoPayload.request.change.additions` | Newly added/repointed DNS records (`name`, `type`, `ttl`, and `rrdata` target IPs/hostnames — singular `rrdata` in Audit Logs vs. `rrdatas` in REST). |
| `protoPayload.request.change.deletions` | Previous DNS records removed or replaced as part of the atomic swap/hijack. |
| `protoPayload.authenticationInfo.principalEmail` | Principal modifying DNS; distinguish `external-dns`/Terraform service accounts from interactive users. |
| `protoPayload.requestMetadata.callerIp` | Source IP submitting the DNS change; correlate with `callerSuppliedUserAgent`. |

### What to Investigate

1. Inspect `request.change.additions[]` and `request.change.deletions[]` for repointed `A`/`CNAME` records on auth/API subdomains, new `NS` delegations, `MX`/`TXT` email tampering, or `_acme-challenge` TXT entries.
2. Check whether target IPs in `rrdata` belong to corporate/GCP infrastructure or unfamiliar external VPS providers.
3. Correlate with companion VPC network tampering: [compute.routes.insert](/events/gcp-compute-routes-insert/), [compute.networks.addPeering](/events/gcp-compute-networks-addpeering/), and [compute.firewalls.insert](/events/gcp-compute-firewalls-insert/).
4. Revert unauthorized DNS records immediately and check Certificate Transparency logs for rogue TLS certificates issued during the exposure window.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` atomically repoints `sso.fantasticlogs.cloud.` (`A`) in managed zone `fantasticlogs-public-zone`, deleting the prior IP (`198.51.100.10`) in `request.change.deletions[]` and adding external IP `203.0.113.66` (TTL `60`) in `request.change.additions[]`. Exact `request.change` field formatting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.dns.record-sets.transaction.execute python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:50:11.120000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "dns.googleapis.com",
    "methodName": "dns.changes.create",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/managedZones/fantasticlogs-public-zone",
        "permission": "dns.changes.create",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/managedZones/fantasticlogs-public-zone",
    "request": {
      "@type": "type.googleapis.com/cloud.dns.api.ChangesCreateRequest",
      "change": {
        "deletions": [
          {
            "name": "sso.fantasticlogs.cloud.",
            "type": "A",
            "ttl": 300,
            "rrdata": [
              "198.51.100.10"
            ]
          }
        ],
        "additions": [
          {
            "name": "sso.fantasticlogs.cloud.",
            "type": "A",
            "ttl": 60,
            "rrdata": [
              "203.0.113.66"
            ]
          }
        ]
      }
    },
    "status": {}
  },
  "insertId": "evt030000000016",
  "resource": {
    "type": "dns_managed_zone",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone_name": "fantasticlogs-public-zone"
    }
  },
  "timestamp": "2026-04-16T10:50:11.340000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:50:11.880000Z"
}
```

### Sources

- [Google Cloud DNS API: changes.create](https://cloud.google.com/dns/docs/reference/v1/changes/create)
- [Cloud DNS Audit Logging](https://cloud.google.com/dns/docs/audit-logging)
- [MITRE ATT&CK T1565](https://attack.mitre.org/techniques/T1565/)
- [MITRE ATT&CK T1557](https://attack.mitre.org/techniques/T1557/)
