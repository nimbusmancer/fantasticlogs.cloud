---
title: "Google Workspace / Cloud Identity: 2SV Disablement & Domain-Wide Delegation"
description: "Weakens 2-Step Verification (2SV) enforcement or authorizes Domain-Wide Delegation (DWD) OAuth scopes in Google Workspace / Cloud Identity."
tactics:
  - defense-impairment
  - persistence
  - credential-access
techniques:
  - T1556.006
  - T1528
csp: GCP
service: GCP - Cloud Identity
tags: ["GCP", "Cloud Identity", "Google Workspace", "MFA", "DWD"]
reviewNote: "Full audit reviewed: November 29, 2026 (Google Cloud & Workspace docs & MITRE ATT&CK v19.1). Sample is synthetic; admin.googleapis.com 2SV disablement and AUTHORIZE_API_CLIENT_ACCESS parameter structures await lab capture."
---

### Event

Records an administrative security-defense modification in Google Workspace / Cloud Identity (`protoPayload.serviceName: admin.googleapis.com`), specifically weakening 2-Step Verification (`CHANGE_TWO_STEP_VERIFICATION_ENFORCEMENT` / `TURN_OFF_2SV` / `2svDisable` in `login.googleapis.com`) or authorizing a GCP Service Account / external OAuth client for **Domain-Wide Delegation (DWD)** (`AUTHORIZE_API_CLIENT_ACCESS`). Domain-Wide Delegation allows a designated OAuth client ID (including any GCP Service Account's `uniqueId`) to impersonate **any** user in the Google Workspace organization—including Super Admins—across authorized OAuth scopes without user interaction or 2SV.

### Security Context

Disabling 2SV (`T1556.006`) or authorizing a rogue GCP service account for Domain-Wide Delegation (`T1528`) provides silent, persistent, MFA-bypassing organizational control—bridging directly between GCP service-account compromises and Workspace/Cloud Identity Super Admin takeover! If an attacker with Super Admin briefly authorizes a GCP service account `clientId` with `https://www.googleapis.com/auth/admin.directory.user` or `mail.google.com`, any actor who later compromises that GCP service account (or calls `iam.serviceAccounts.signJwt` on it!) can mint impersonated Super Admin tokens indefinitely.

### Log Source

Google Cloud Audit Logs synced from Google Workspace / Cloud Identity (**Organization-level Admin Activity log**, `organizations/<org-id>/logs/cloudaudit.googleapis.com%2Factivity`), with `protoPayload.serviceName: admin.googleapis.com` (`AUTHORIZE_API_CLIENT_ACCESS`, `CHANGE_TWO_STEP_VERIFICATION_ENFORCEMENT`, `ALLOW_STRONG_AUTHENTICATION`) and `login.googleapis.com` (`2svDisable`). Requires Workspace Audit Log Sharing enabled.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Identifies high-impact Workspace security-setting edits (illustrated with `google.admin.AdminService.authorizeApiClientAccess`). |
| `protoPayload.authenticationInfo.principalEmail` | Super Admin authorizing Domain-Wide Delegation or disabling 2SV. |
| `protoPayload.metadata.event` | Captures `CLIENT_ID` (matches a GCP Service Account's numeric `uniqueId`!), `API_SCOPES`, or modified 2SV `NEW_VALUE` / `ORG_UNIT_NAME`. |
| `protoPayload.requestMetadata.callerIp` | Source IP executing the security weakening; correlate with Workspace login logs. |
| `logName` | Organization-level Admin Activity stream (`organizations/<org-id>/logs/cloudaudit.googleapis.com%2Factivity`). |
| `timestamp` | Exact timestamp the DWD client or 2SV exemption took effect. |

### What to Investigate

1. For `AUTHORIZE_API_CLIENT_ACCESS`, map `CLIENT_ID` against all GCP service accounts (`gcloud iam service-accounts list --format="table(email,uniqueId)"`) to check if a GCP service account was just granted organization-wide impersonation—and inspect `API_SCOPES` for Admin SDK, Gmail, or Drive scopes.
2. Check for companion GCP service account creation or key/JWT abuse targeting that `CLIENT_ID`: [CreateServiceAccount](/events/gcp-iam-createserviceaccount/), [CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), and [SignJwt](/events/gcp-iam-serviceaccounts-signjwt/) (the exact API used to mint DWD assertions!).
3. For 2SV disablement events (`2svDisable` / `CHANGE_TWO_STEP_VERIFICATION_ENFORCEMENT`), check preceding [Cloud Identity logins](/events/gcp-workspace-login-success/) and [Super Admin grants](/events/gcp-workspace-admin-grant-privilege/).
4. Immediately remove unauthorized DWD client IDs in Admin Console (*Security > API controls > Domain-wide delegation*) and re-enforce mandatory 2SV across all OUs.

### Sample Event

**Synthetic scenario.** `hermione@fantasticlogs.cloud` authorizes a GCP service account (`CLIENT_ID: 112233445566778899001`) for Domain-Wide Delegation with `https://www.googleapis.com/auth/admin.directory.user` and `https://www.googleapis.com/auth/admin.directory.rolemanagement` scopes. Exact `methodName` and `parameter` keys remain unverified against a live lab capture.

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
        "time": "2026-04-16T10:06:04.210000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "admin.googleapis.com",
    "methodName": "google.admin.AdminService.authorizeApiClientAccess",
    "resourceName": "organizations/100000000001",
    "metadata": {
      "@type": "type.googleapis.com/ccc_hosted_reporting.ActivityProto",
      "activityId": {
        "uniqQualifier": "7109283746519283855",
        "timeUsec": "1776333964210000"
      },
      "event": [
        {
          "eventName": "AUTHORIZE_API_CLIENT_ACCESS",
          "eventType": "DOMAIN_SETTINGS",
          "parameter": [
            {
              "name": "CLIENT_ID",
              "value": "112233445566778899001",
              "type": "TYPE_STRING"
            },
            {
              "name": "API_SCOPES",
              "value": "https://www.googleapis.com/auth/admin.directory.user,https://www.googleapis.com/auth/admin.directory.rolemanagement",
              "type": "TYPE_STRING"
            }
          ]
        }
      ]
    },
    "status": {}
  },
  "insertId": "evt030000000003",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "method": "google.admin.AdminService.authorizeApiClientAccess",
      "service": "admin.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:06:04.410000Z",
  "severity": "NOTICE",
  "logName": "organizations/100000000001/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:06:05.120000Z"
}
```

### Sources

- [Google Workspace Admin SDK: Admin audit log events (DOMAIN_SETTINGS & SECURITY_SETTINGS)](https://developers.google.com/admin-sdk/reports/v1/appendix/activity/admin-domain-settings)
- [Google Cloud: Best practices for mitigating Domain-Wide Delegation risks](https://cloud.google.com/iam/docs/best-practices-for-using-service-accounts-with-domain-wide-delegation)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
