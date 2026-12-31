---
title: "Google Workspace / Cloud Identity: GRANT_ADMIN_PRIVILEGE"
description: "Assigns a Google Workspace or Cloud Identity administrative role (such as Super Admin or Organization Admin) to a user."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: GCP
service: GCP - Cloud Identity
tags: ["GCP", "Cloud Identity", "Google Workspace"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Workspace Admin SDK DELEGATED_ADMIN_SETTINGS & Cloud Logging gsuite-audit docs; MITRE ATT&CK v19.1). Sample is synthetic; admin.googleapis.com GRANT_ADMIN_PRIVILEGE methodName and parameter keys await lab capture."
---

### Event

Assigns a Google Workspace or Cloud Identity administrative role—such as **Super Admin** (`_SEED_ADMIN_ROLE`), Groups Admin, or User Management Admin—to a user (`protoPayload.serviceName: admin.googleapis.com`, `eventName: ASSIGN_ROLE` under `DELEGATED_ADMIN_SETTINGS` or `GRANT_ADMIN_PRIVILEGE` under `USER_SETTINGS`). In Google Cloud environments backed by Cloud Identity / Google Workspace, a **Super Admin** holds implicit root authority over the entire GCP Organization: they can re-grant themselves `roles/resourcemanager.organizationAdmin` at any time even if removed from GCP IAM policies!

### Security Context

Granting Super Admin or elevated Cloud Identity roles is the ultimate GCP Organization takeover and persistence primitive (`T1098.003`), directly equivalent to Microsoft Entra's `Add Member To Role` (`Global Administrator`) and AWS Organizations `AssumeRoot`. Because Super Admin assignments are rare and tightly controlled break-glass operations, **every** `ASSIGN_ROLE` / `GRANT_ADMIN_PRIVILEGE` event—especially assigning Super Admin or modifying privileged Google Groups tied to GCP Organization IAM—should trigger a critical security alert.

### Log Source

Google Cloud Audit Logs synced from Google Workspace / Cloud Identity (**Organization-level Admin Activity log**, `organizations/<org-id>/logs/cloudaudit.googleapis.com%2Factivity`), with `protoPayload.serviceName: admin.googleapis.com` and `protoPayload.methodName: google.admin.AdminService.assignRole` (`ASSIGN_ROLE` / `DELEGATED_ADMIN_SETTINGS`) or `google.admin.AdminService.grantAdminPrivilege` (`GRANT_ADMIN_PRIVILEGE` / `USER_SETTINGS`; also monitor `ADD_GROUP_MEMBER` for admin groups). Requires Google Workspace Audit Log Sharing enabled in Admin Console.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Workspace/Cloud Identity administrative role grant (`google.admin.AdminService.assignRole` or `google.admin.AdminService.grantAdminPrivilege`). |
| `protoPayload.authenticationInfo.principalEmail` | Super Admin executing the privilege assignment; verify against approved break-glass change tickets. |
| `protoPayload.metadata.event` | For `ASSIGN_ROLE` (`DELEGATED_ADMIN_SETTINGS`), captures both `ROLE_NAME` (alert immediately on `_SEED_ADMIN_ROLE` / `Super Admin`) and `USER_EMAIL`; for `GRANT_ADMIN_PRIVILEGE` (`USER_SETTINGS`), captures `USER_EMAIL` without a `ROLE_NAME` parameter. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the role grant; correlate with `login.googleapis.com` sign-in events. |
| `logName` | Organization-level Admin Activity stream (`organizations/<org-id>/logs/cloudaudit.googleapis.com%2Factivity`). |
| `timestamp` | Exact time the user gained root Cloud Identity / GCP Organization authority. |

### What to Investigate

1. Inspect `USER_EMAIL` (and `ROLE_NAME` on `ASSIGN_ROLE` events; `GRANT_ADMIN_PRIVILEGE` emits `USER_EMAIL` without `ROLE_NAME`) in `protoPayload.metadata.event[].parameter[]` and validate against an approved break-glass or IAM ticket immediately.
2. Trace the initiating admin's preceding [Cloud Identity login](/events/gcp-workspace-login-success/) for suspicious IP, missing 2SV, or session hijacking.
3. Check for immediate follow-on abuse across both Cloud Identity and GCP: [2SV disablement / Domain-Wide Delegation](/events/gcp-workspace-admin-2sv-and-dwd/), [GCP IAM policy bindings](/events/gcp-add-iam-policy-binding/), [Org Policy weakening](/events/gcp-orgpolicy-updatepolicy/), or [Workload Identity Federation backdoors](/events/gcp-iam-createworkloadidentitypoolprovider/).
4. Revoke unauthorized Super Admin assignments immediately, reset sessions for both grantor and grantee, and audit all GCP Organization IAM bindings.

### Sample Event

**Synthetic scenario.** `hermione@fantasticlogs.cloud` (compromised admin session from external IP `203.0.113.66`) assigns the `_SEED_ADMIN_ROLE` (Super Admin) role to `draco@fantasticlogs.cloud`. Exact `methodName` and `parameter` names remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "hermione@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "requestAttributes": {
        "time": "2026-04-16T10:04:18.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "admin.googleapis.com",
    "methodName": "google.admin.AdminService.assignRole",
    "resourceName": "organizations/100000000001",
    "metadata": {
      "@type": "type.googleapis.com/ccc_hosted_reporting.ActivityProto",
      "activityId": {
        "uniqQualifier": "7109283746519283799",
        "timeUsec": "1776333858110000"
      },
      "event": [
        {
          "eventName": "ASSIGN_ROLE",
          "eventType": "DELEGATED_ADMIN_SETTINGS",
          "parameter": [
            {
              "name": "ROLE_NAME",
              "value": "_SEED_ADMIN_ROLE",
              "type": "TYPE_STRING"
            },
            {
              "name": "USER_EMAIL",
              "value": "draco@fantasticlogs.cloud",
              "type": "TYPE_STRING"
            }
          ]
        }
      ]
    },
    "status": {}
  },
  "insertId": "evt030000000002",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "method": "google.admin.AdminService.assignRole",
      "service": "admin.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:04:18.310000Z",
  "severity": "NOTICE",
  "logName": "organizations/100000000001/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:04:19.120000Z"
}
```

### Sources

- [Google Workspace Admin SDK: Admin audit log events (DELEGATED_ADMIN_SETTINGS)](https://developers.google.com/admin-sdk/reports/v1/appendix/activity/admin-delegated-admin-settings)
- [Google Cloud: Google Workspace Audit Logs in Cloud Logging](https://cloud.google.com/logging/docs/audit/gsuite-audit)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
