---
title: "Google Workspace / Cloud Identity: 2SV Disablement & Domain-Wide Delegation"
description: "Weakens 2-Step Verification (2SV) enforcement or authorizes Domain-Wide Delegation (DWD) OAuth scopes in Google Workspace / Cloud Identity."
tactics:
  - defense-impairment
  - persistence
  - privilege-escalation
techniques:
  - T1556.006
  - T1098.003
csp: GCP
service: GCP - Cloud Identity
tags: ["GCP", "Cloud Identity", "Google Workspace", "MFA", "DWD"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Workspace Admin SDK DOMAIN_SETTINGS & Cloud Logging gsuite-audit docs; MITRE ATT&CK v19.1). Sample is synthetic; admin.googleapis.com 2SV and AUTHORIZE_API_CLIENT_ACCESS parameter structures await lab capture."
---

### Event

Records an administrative security-defense modification in Google Workspace / Cloud Identity (`protoPayload.serviceName: admin.googleapis.com`), specifically weakening 2-Step Verification (`ALLOW_STRONG_AUTHENTICATION` / `ENFORCE_STRONG_AUTHENTICATION` / `UNENROLL_USER_FROM_STRONG_AUTH` / `CHANGE_TWO_STEP_VERIFICATION_FREQUENCY` in `admin.googleapis.com`, or user-level `2svDisable` in `login.googleapis.com`) or authorizing a GCP Service Account / external OAuth client for **Domain-Wide Delegation (DWD)** (`AUTHORIZE_API_CLIENT_ACCESS`). Domain-Wide Delegation allows a designated OAuth client ID (`API_CLIENT_NAME`, including any GCP Service Account's `uniqueId`) to impersonate **any** user in the Google Workspace organization—including Super Admins—across authorized OAuth scopes without user interaction or 2SV.

### Security Context

Disabling 2SV (`T1556.006`) or authorizing a rogue GCP service account for Domain-Wide Delegation (`T1098.003`, parallel to Azure `Add App Role Assignment To Service Principal`) provides silent, persistent, MFA-bypassing organizational control—bridging directly between GCP service-account compromises and Workspace/Cloud Identity Super Admin takeover. If an attacker with Super Admin briefly authorizes a GCP service account (`API_CLIENT_NAME`) with `https://www.googleapis.com/auth/admin.directory.user` or `mail.google.com`, any actor who later compromises that GCP service account (or calls `iam.serviceAccounts.signJwt` on it) can mint impersonated Super Admin tokens indefinitely.

### Log Source

Google Cloud Audit Logs synced from Google Workspace / Cloud Identity across **two separate Organization-level streams** (both require **Google Workspace Audit Log Sharing** to be explicitly enabled in the Workspace Admin Console under *Account > Account settings > Legal and compliance > Sharing options*):
- **Admin Activity (`organizations/<org-id>/logs/cloudaudit.googleapis.com%2Factivity`):** `protoPayload.serviceName: admin.googleapis.com` for `AUTHORIZE_API_CLIENT_ACCESS` (`google.admin.AdminService.authorizeApiClientAccess`), `ALLOW_STRONG_AUTHENTICATION` (`allowStrongAuthentication`), `ENFORCE_STRONG_AUTHENTICATION` (`enforceStrongAuthentication`), `UNENROLL_USER_FROM_STRONG_AUTH` (`unenrollUserFromStrongAuth`), and `CHANGE_TWO_STEP_VERIFICATION_FREQUENCY`.
- **Data Access (`organizations/<org-id>/logs/cloudaudit.googleapis.com%2Fdata_access`):** `protoPayload.serviceName: login.googleapis.com` for `google.login.LoginService.2svDisable` events. Filtering only `%2Factivity` misses `login.googleapis.com` `2svDisable` records, and reading `%2Fdata_access` entries in `_Default` requires **`roles/logging.privateLogViewer`** at the organization level.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.serviceName`, `protoPayload.methodName` | Distinguishes `admin.googleapis.com` DWD/2SV edits (`authorizeApiClientAccess`, `allowStrongAuthentication`, `enforceStrongAuthentication`, `unenrollUserFromStrongAuth`) from `login.googleapis.com` `google.login.LoginService.2svDisable`. |
| `protoPayload.authenticationInfo.principalEmail` | Super Admin authorizing Domain-Wide Delegation or modifying 2SV enforcement. |
| `protoPayload.metadata.event` | Captures `eventName` and parameters: `API_CLIENT_NAME` (matches a GCP Service Account's numeric `uniqueId` or OAuth client ID), `API_SCOPES`, and `DOMAIN_NAME` for `AUTHORIZE_API_CLIENT_ACCESS`, or `NEW_VALUE` / `OLD_VALUE` / `ORG_UNIT_NAME` / `USER_EMAIL` for 2SV changes. |
| `protoPayload.requestMetadata.callerIp` | Source IP executing the security weakening; correlate with Workspace login logs. |
| `logName` | Organization-level Admin Activity (`%2Factivity`) for `admin.googleapis.com` or Data Access (`%2Fdata_access`, requires `roles/logging.privateLogViewer`) for `login.googleapis.com`. |
| `timestamp` | Exact timestamp the DWD client or 2SV exemption took effect. |

### What to Investigate

1. For `AUTHORIZE_API_CLIENT_ACCESS`, map `API_CLIENT_NAME` against all GCP service accounts (`gcloud iam service-accounts list --format="table(email,uniqueId)"`) to check if a GCP service account was just granted organization-wide impersonation—and inspect `API_SCOPES` for Admin SDK, Gmail, or Drive scopes.
2. Check for companion GCP service account creation or key/JWT abuse targeting that `API_CLIENT_NAME`: [CreateServiceAccount](/events/gcp-iam-createserviceaccount/), [CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), and [SignJwt](/events/gcp-iam-serviceaccounts-signjwt/) (the exact API used to mint DWD assertions!).
3. For 2SV disablement events (`2svDisable`, `UNENROLL_USER_FROM_STRONG_AUTH`, `ENFORCE_STRONG_AUTHENTICATION`, `ALLOW_STRONG_AUTHENTICATION`), check preceding [Cloud Identity logins](/events/gcp-workspace-login-success/) and [Super Admin grants](/events/gcp-workspace-admin-grant-privilege/).
4. Immediately remove unauthorized DWD client IDs in Admin Console (*Security > API controls > Domain-wide delegation*) and re-enforce mandatory 2SV across all OUs.

### Sample Event

**Synthetic scenario.** `hermione@fantasticlogs.cloud` authorizes a GCP service account (`API_CLIENT_NAME: 112233445566778899001`) for Domain-Wide Delegation with `https://www.googleapis.com/auth/admin.directory.user` and `https://www.googleapis.com/auth/admin.directory.rolemanagement` scopes. Exact `methodName` and optional `parameter` keys remain unverified against a live lab capture.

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
              "name": "API_CLIENT_NAME",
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
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
