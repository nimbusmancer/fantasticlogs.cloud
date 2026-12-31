---
title: AccessContextManager.UpdateServicePerimeter
description: "Modifies a VPC Service Controls perimeter, protected projects/services, or ingress/egress rules."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: GCP
service: GCP - VPC Service Controls
tags: ["GCP", "VPC Service Controls"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Access Context Manager & Cloud Audit Logs docs; MITRE ATT&CK v19.1). Sample is synthetic; exact AccessContextManager UpdateServicePerimeter LRO and spec/status nesting await lab capture."
---

### Event

`google.identity.accesscontextmanager.v1.AccessContextManager.UpdateServicePerimeter` updates an Access Context Manager VPC Service Controls perimeter (using `updateMask`) — including which projects (`status.resources`) and Google Cloud APIs (`status.restrictedServices`, such as `storage.googleapis.com`, `bigquery.googleapis.com`, `secretmanager.googleapis.com`) are protected, as well as `accessLevels`, `ingressPolicies`, and `egressPolicies`.

### Security Context

VPC Service Controls is GCP's flagship data-exfiltration boundary preventing stolen credentials from exporting BigQuery tables, Cloud Storage objects, or Secret Manager values to external projects or unauthorized networks. Punching a hole in a perimeter — by removing a sensitive project from `status.resources`, dropping a service from `restrictedServices`, or adding a permissive `egressPolicies` rule pointing to an attacker's GCP project — directly impairs cloud boundary defenses (`T1686.001`) right before data exfiltration.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: accesscontextmanager.googleapis.com` and `protoPayload.methodName: google.identity.accesscontextmanager.v1.AccessContextManager.UpdateServicePerimeter` (also monitor `DeleteServicePerimeter`, `ReplaceServicePerimeters`, and `UpdateAccessLevel`). Logged at the **organization** (or scoped policy) level and always enabled in `_Required`. Correlate `operation.id` to completion (`operation.last: true`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the VPC Service Controls perimeter. |
| `protoPayload.resourceName` | Target Access Policy and perimeter path (`accessPolicies/{id}/servicePerimeters/{name}`). |
| `protoPayload.request.updateMask` | Which perimeter fields changed (`status.resources`, `status.restrictedServices`, `status.egressPolicies`, `status.ingressPolicies`). |
| `protoPayload.request.servicePerimeter.status.egressPolicies`, `protoPayload.request.servicePerimeter.status.resources` | Added egress exceptions (watch for unfamiliar external `projects/*` or `ANY_IDENTITY`) and any projects removed from protection. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `accesscontextmanager.servicePerimeters.update` permission and outcome. |
| `operation.id`, `operation.first`, `protoPayload.requestMetadata.callerIp`, `timestamp` | LRO correlation ID, source IP, and update time. |

### What to Investigate

1. Confirm completion (`operation.last: true`) and diff `status.resources`, `status.restrictedServices`, `status.accessLevels`, `status.ingressPolicies`, and `status.egressPolicies` against IaC state or Cloud Asset Inventory.
2. Flag any newly added `egressPolicies` allowing egress to external project numbers, `ANY_SERVICE_ACCOUNT` / `ANY_IDENTITY`, or `storage.googleapis.com` / `bigquery.googleapis.com`.
3. Search immediately after `timestamp` inside protected projects for data-exfiltration events previously blocked by VPC-SC: [bigquery.jobs.insert](/events/gcp-bigquery-jobs-insert/), [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/), [storage.objects.get](/events/gcp-storage-objects-get/), or [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/).
4. Check for prior VPC-SC `Policy Denied` (`cloudaudit.googleapis.com%2Fpolicy`, i.e., `LOG_ID("cloudaudit.googleapis.com/policy")` containing `VpcServiceControlAuditMetadata`) entries from the same caller or IP — attackers frequently hit a VPC-SC block first, then modify the perimeter to bypass it.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates VPC-SC perimeter `prod_data_perimeter` (`updateMask: "status.egressPolicies"`) to add an egress rule permitting `storage.googleapis.com` and `bigquery.googleapis.com` operations toward external project `projects/666999888777`. Neither operation completion nor subsequent data exports are shown in this `first: true` LRO record. Exact `servicePerimeter.status` field nesting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.access-context-manager.perimeters.update invocation-id/90000000000000000000020000000024 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T10:36:12.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "accesscontextmanager.googleapis.com",
    "methodName": "google.identity.accesscontextmanager.v1.AccessContextManager.UpdateServicePerimeter",
    "authorizationInfo": [
      {
        "resource": "accessPolicies/987654321012/servicePerimeters/prod_data_perimeter",
        "permission": "accesscontextmanager.servicePerimeters.update",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "accessPolicies/987654321012/servicePerimeters/prod_data_perimeter",
    "request": {
      "@type": "type.googleapis.com/google.identity.accesscontextmanager.v1.UpdateServicePerimeterRequest",
      "updateMask": "status.egressPolicies",
      "servicePerimeter": {
        "name": "accessPolicies/987654321012/servicePerimeters/prod_data_perimeter",
        "status": {
          "egressPolicies": [
            {
              "egressFrom": {
                "identityType": "ANY_IDENTITY"
              },
              "egressTo": {
                "resources": [
                  "projects/666999888777"
                ],
                "operations": [
                  {
                    "serviceName": "storage.googleapis.com",
                    "methodSelectors": [
                      {
                        "method": "*"
                      }
                    ]
                  },
                  {
                    "serviceName": "bigquery.googleapis.com",
                    "methodSelectors": [
                      {
                        "method": "*"
                      }
                    ]
                  }
                ]
              }
            }
          ]
        }
      }
    }
  },
  "insertId": "evt020000000024",
  "resource": {
    "type": "organization",
    "labels": {
      "organization_id": "555123456789"
    }
  },
  "timestamp": "2026-04-16T10:36:12.310000Z",
  "severity": "NOTICE",
  "logName": "organizations/555123456789/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operations/accessPolicies/987654321012/synthetic-vpcsc-op-0024",
    "producer": "accesscontextmanager.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:36:12.610000Z"
}
```

### Sources

- [Access Context Manager API: servicePerimeters.patch](https://docs.cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies.servicePerimeters/patch)
- [VPC Service Controls Audit Logging](https://docs.cloud.google.com/vpc-service-controls/docs/audit-logging)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
