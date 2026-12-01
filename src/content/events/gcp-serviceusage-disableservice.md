---
title: ServiceUsage.DisableService
description: "Disables a Google Cloud API service on a project—potentially blinding security services such as Security Command Center, VPC-SC, or Cloud Asset Inventory."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: GCP
service: GCP - Service Usage
tags: ["GCP", "Service Usage"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; ServiceUsage DisableService LRO response structure awaits lab capture."
---

### Event

Disables a Google Cloud API (`google.api.serviceusage.v1.ServiceUsage.DisableService`) on a project—for example, disabling `securitycenter.googleapis.com`, `accesscontextmanager.googleapis.com`, `cloudasset.googleapis.com`, `binaryauthorization.googleapis.com`, or `ids.googleapis.com`. Companion `ServiceUsage.EnableService` / `BatchEnableServices` is equally informative for threat hunting because attackers routinely enable previously unused APIs (`cloudfunctions.googleapis.com`, `cloudbuild.googleapis.com`, `aiplatform.googleapis.com`, `iap.googleapis.com`) needed to execute their attack chain.

### Security Context

Disabling security, posture, or governance APIs via Service Usage is a blunt cloud defense-impairment technique (`T1685`), whereas unexpectedly enabling serverless, build, or AI APIs (`EnableService`) in a dormant or restricted project often reveals staging for privilege escalation (`actAs`), cryptojacking, or exfiltration. Because APIs are enabled during initial Terraform project bootstrapping and rarely disabled in production, any `DisableService` targeting a security/monitoring API—or `EnableService` activating high-risk compute/AI APIs from an interactive caller—merits rapid triage.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: serviceusage.googleapis.com` and `protoPayload.methodName: google.api.serviceusage.v1.ServiceUsage.DisableService` (monitor alongside `EnableService` and `BatchEnableServices`). Because `DisableService` executes as a long-running operation, correlate `operation.id` from `operation.first: true` to `operation.last: true` to confirm whether disablement completed or was blocked by dependent services.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Disables a GCP API service (`google.api.serviceusage.v1.ServiceUsage.DisableService`; watch `EnableService` too). |
| `protoPayload.resourceName` | Exact project and disabled API service (for example, `projects/fantasticlogs-prod/services/securitycenter.googleapis.com`). |
| `protoPayload.request.disableDependentServices` | `true` forces cascading disablement of dependent security/monitoring APIs. |
| `protoPayload.authenticationInfo.principalEmail` | Principal disabling the API; verify against platform IaC service accounts. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the API disablement; correlate with `callerSuppliedUserAgent`. |
| `timestamp` | Marks start of the security-API outage window. |

### What to Investigate

1. Check which service API in `protoPayload.resourceName` was disabled—prioritize `securitycenter`, `accesscontextmanager`, `binaryauthorization`, `cloudasset`, `logging`, `monitoring`, and `ids`.
2. Search `serviceusage.googleapis.com` for companion `EnableService` calls by the same principal activating attacker-useful APIs (`cloudbuild`, `cloudfunctions`, `run`, `notebooks`, `aiplatform`).
3. Correlate with parallel defense impairment: [SecurityCenter.CreateMuteConfig](/events/gcp-securitycenter-createmuteconfig/), [OrgPolicy.DeletePolicy](/events/gcp-orgpolicy-deletepolicy/), [SetIamPolicy (auditConfigs)](/events/gcp-resourcemanager-setiampolicy-auditconfigs/), or [UpdateSink](/events/gcp-logging-sinks-update/).
4. Re-enable disabled security APIs immediately and enforce `constraints/gcp.restrictServiceUsage` / IAM least privilege (`roles/serviceusage.serviceUsageAdmin`).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` disables `binaryauthorization.googleapis.com` on `fantasticlogs-prod` via `gcloud services disable` before deploying an unsigned container image. Exact LRO `operation` metadata remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.services.disable python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:35:08.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "serviceusage.googleapis.com",
    "methodName": "google.api.serviceusage.v1.ServiceUsage.DisableService",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/services/binaryauthorization.googleapis.com",
        "permission": "serviceusage.services.disable",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/services/binaryauthorization.googleapis.com",
    "request": {
      "@type": "type.googleapis.com/google.api.serviceusage.v1.DisableServiceRequest",
      "name": "projects/fantasticlogs-prod/services/binaryauthorization.googleapis.com",
      "disableDependentServices": true
    },
    "status": {}
  },
  "insertId": "evt030000000011",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.api.serviceusage.v1.ServiceUsage.DisableService",
      "service": "serviceusage.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:35:08.340000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operations/services.disable.synthetic-0011",
    "producer": "serviceusage.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:35:08.920000Z"
}
```

### Sources

- [Google Cloud Service Usage API: services.disable](https://cloud.google.com/service-usage/docs/reference/rest/v1/services/disable)
- [Service Usage Audit Logging](https://cloud.google.com/service-usage/docs/audit-logging)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
