---
title: SetIamPolicy (auditConfigs)
description: "Modifies project, folder, or organization IAM auditConfigs to disable Data Access audit logs or exempt principals."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM", "Cloud Logging"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact SetIamPolicy auditConfigDeltas serialization awaits lab capture."
---

### Event

In Google Cloud, Data Access audit log collection (`ADMIN_READ`, `DATA_READ`, `DATA_WRITE`) and per-principal logging exemptions (`exemptedMembers`) are stored directly inside Resource Manager IAM policies under `auditConfigs` — and modified via `cloudresourcemanager.googleapis.com` `SetIamPolicy` (the exact same method used by [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), passing `updateMask` including `auditConfigs`). Both `auditConfigs` and `exemptedMembers` are **unioned additively** down the Organization → Folder → Project hierarchy: removing a project-level `auditConfig` leaves parent org/folder Data Access logging active, **but** adding a principal to `exemptedMembers` at the project level stops Data Access logging for that identity even when parent policies enable logging (only the Org Policy constraint `constraints/iam.disableAuditLoggingExemption` blocks project-level exemptions).

### Security Context

Tampering with `auditConfigs` — either removing `DATA_READ`/`DATA_WRITE` for critical services (`secretmanager.googleapis.com`, `iamcredentials.googleapis.com`, `storage.googleapis.com`, `cloudsql.googleapis.com`, `allServices`) or secretly adding an attacker principal to `exemptedMembers` — is one of the stealthiest GCP logging-impairment attacks (`T1685.002`, GCP's direct counterpart to AWS `cloudtrail:PutEventSelectors` / `StopLogging`). It leaves Cloud Logging sinks and exclusions untouched while silently blinding Data Access telemetry. Admin Activity logs (`_Required`) can never be disabled via `auditConfigs`.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudresourcemanager.googleapis.com` and `protoPayload.methodName: SetIamPolicy` where `protoPayload.serviceData.policyDelta.auditConfigDeltas` (or `protoPayload.request.policy.auditConfigs`) is present. Admin Activity logs are always enabled in `_Required`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying Data Access audit logging configuration. |
| `protoPayload.resourceName` | Scope where audit logging changed (`projects/*`, `folders/*`, or `organizations/*`). |
| `protoPayload.serviceData.policyDelta.auditConfigDeltas` | Concise `ADD`/`REMOVE` deltas on `service`, `logType` (`DATA_READ`/`DATA_WRITE`/`ADMIN_READ`), and `exemptedMember` — primary detection field! |
| `protoPayload.request.policy.auditConfigs`, `protoPayload.response.auditConfigs` | Full submitted and returned `auditConfigs` list; verify whether `allServices` or high-value services lost logging. |
| `protoPayload.request.updateMask` | Confirms `auditConfigs` was targeted by the `SetIamPolicy` write. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `resourcemanager.projects.setIamPolicy` permission and outcome. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/IaC client string, and modification time. |

### What to Investigate

1. Confirm the outcome and inspect `auditConfigDeltas` for any `REMOVE` of `DATA_READ`/`DATA_WRITE`/`ADMIN_READ` or any `ADD` of `exemptedMember` (especially human users or workload service accounts!).
2. Check parent folder and organization IAM `auditConfigs` (to verify whether removed `logType` entries remain enabled above the project) and verify whether `constraints/iam.disableAuditLoggingExemption` is enforced—remember that `exemptedMembers` unions additively down the hierarchy, so parent `auditConfigs` alone do **not** override a child project's `exemptedMembers`.
3. Investigate what the newly exempted principal (or caller) did immediately after `timestamp` — correlate Admin Activity logs and watch for missing Data Access trails around [SecretManagerService.AccessSecretVersion](/events/gcp-secretmanagerservice-accesssecretversion/), [generateAccessToken](/events/gcp-generateaccesstoken/), [storage.objects.get](/events/gcp-storage-objects-get/), or [cloudsql.instances.export](/events/gcp-cloudsql-instances-export/).
4. Check companion logging tampering: [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), [logging.sinks.update](/events/gcp-logging-sinks-update/), [logging.sinks.delete](/events/gcp-logging-sinks-delete/), and [google.logging.v2.LoggingServiceV2.DeleteLog](/events/gcp-google-logging-v2-loggingservicev2-deletelog/).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls Resource Manager `SetIamPolicy` (`updateMask: "auditConfigs,etag"`) on `projects/fantasticlogs-prod` to add `user:draco@fantasticlogs.cloud` to `exemptedMembers` for `allServices` `DATA_READ` and `DATA_WRITE` Data Access logs. Because `exemptedMembers` unions additively down Organization → Folder → Project, parent `auditConfigs` do not override this exemption unless `constraints/iam.disableAuditLoggingExemption` blocks it. Exact `auditConfigDeltas` field names remain unverified against a live lab capture.

```json
{
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.projects.set-iam-policy invocation-id/90000000000000000000020000000026 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64)",
      "requestAttributes": {
        "time": "2026-04-16T10:50:11.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudresourcemanager.googleapis.com",
    "methodName": "SetIamPolicy",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "resourcemanager.projects.setIamPolicy",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod",
    "request": {
      "@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest",
      "resource": "projects/fantasticlogs-prod",
      "updateMask": "auditConfigs,etag",
      "policy": {
        "auditConfigs": [
          {
            "service": "allServices",
            "auditLogConfigs": [
              {
                "logType": "DATA_READ",
                "exemptedMembers": [
                  "user:draco@fantasticlogs.cloud"
                ]
              },
              {
                "logType": "DATA_WRITE",
                "exemptedMembers": [
                  "user:draco@fantasticlogs.cloud"
                ]
              }
            ]
          }
        ],
        "etag": "YXVkaXQtYmVmb3Jl"
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.v1.Policy",
      "auditConfigs": [
        {
          "service": "allServices",
          "auditLogConfigs": [
            {
              "logType": "DATA_READ",
              "exemptedMembers": [
                "user:draco@fantasticlogs.cloud"
              ]
            },
            {
              "logType": "DATA_WRITE",
              "exemptedMembers": [
                "user:draco@fantasticlogs.cloud"
              ]
            }
          ]
        }
      ],
      "etag": "YXVkaXQtYWZ0ZXI="
    },
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "auditConfigDeltas": [
          {
            "action": "ADD",
            "service": "allServices",
            "exemptedMember": "user:draco@fantasticlogs.cloud",
            "logType": "DATA_READ"
          },
          {
            "action": "ADD",
            "service": "allServices",
            "exemptedMember": "user:draco@fantasticlogs.cloud",
            "logType": "DATA_WRITE"
          }
        ]
      }
    }
  },
  "insertId": "evt020000000026",
  "resource": {
    "type": "project",
    "labels": {
      "project_id": "fantasticlogs-prod"
    }
  },
  "timestamp": "2026-04-16T10:50:11.310000Z",
  "severity": "NOTICE",
  "receiveTimestamp": "2026-04-16T10:50:11.610000Z"
}
```

### Sources

- [Configure Data Access Audit Logs (IAM auditConfigs)](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [Resource Manager Audit Logging](https://docs.cloud.google.com/resource-manager/docs/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
