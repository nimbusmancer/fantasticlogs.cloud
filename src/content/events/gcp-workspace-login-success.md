---
title: "Google Workspace / Cloud Identity: login_success"
description: "Records a human Google Workspace or Cloud Identity user authentication event exported into Google Cloud Audit Logs."
tactics:
  - initial-access
  - stealth
techniques:
  - T1078.004
csp: GCP
service: GCP - Cloud Identity
tags: ["GCP", "Cloud Identity", "Google Workspace", "Sign-In Logs"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud gsuite-audit & Workspace Login audit log docs; MITRE ATT&CK v19.1). Sample is synthetic; Google Workspace-to-Cloud-Logging login.googleapis.com metadata parameter nesting awaits lab capture."
---

### Event

Records a successful human sign-in (`protoPayload.serviceName: login.googleapis.com`, `protoPayload.methodName: google.login.LoginService.loginSuccess`) from Google Workspace or Cloud Identity when **Google Workspace Audit Log Sharing to Google Cloud Logging** is enabled. Because Google Cloud IAM delegates human authentication entirely to Google Workspace / Cloud Identity, this organization-level audit stream is the primary human sign-in telemetry for every GCP Console and `gcloud auth login` session—GCP's direct counterpart to AWS `ConsoleLogin` and Microsoft Entra `SigninLogs`.

### Security Context

Monitoring Cloud Identity / Google Workspace login logs is essential for catching initial access with compromised human cloud credentials (`T1078.004`), phishing/AiTM session theft, and stealthy logins from unfamiliar geographies, anonymizers, or non-corporate devices. High-signal fields inside `protoPayload.metadata.event[].parameter[]` include `is_suspicious: true`, `is_second_factor: false` (password-only login bypassing 2SV), `login_type` (`google_password`, `saml`, `reauth`), and `login_challenge_method`. Normal remote logins generate high volume, so focus alerts on Super Admins, Organization Admins, `is_suspicious: true`, `is_second_factor: false`, and logins from anomalous ASNs immediately preceding GCP API activity.

### Log Source

Google Cloud Audit Logs synced from Google Workspace / Cloud Identity (**Organization-level Data Access log**, `organizations/<org-id>/logs/cloudaudit.googleapis.com%2Fdata_access`, `resource.type: audited_resource`), with `protoPayload.serviceName: login.googleapis.com` and `protoPayload.methodName: google.login.LoginService.loginSuccess` (also monitor `loginFailure`, `loginVerification`, and `suspiciousLogin`). **Not enabled by default in GCP:** requires enabling Google Workspace Audit Log Sharing in the Google Admin Console under *Account > Account settings > Legal and compliance > Sharing options*, and reading `%2Fdata_access` entries in `_Default` requires **`roles/logging.privateLogViewer`** at the organization level.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Identifies authentication outcome (`google.login.LoginService.loginSuccess` vs. `loginFailure` or `suspiciousLogin`). |
| `protoPayload.authenticationInfo.principalEmail` | Human Workspace / Cloud Identity user authenticating to GCP and Google Workspace. |
| `protoPayload.requestMetadata.callerIp` | Source IP observed by Google authentication servers; correlate with downstream `gcloud` / Console GCP audit logs. |
| `protoPayload.metadata.event` | Contains Workspace login parameters including `login_type`, `is_suspicious`, `is_second_factor`, and `login_challenge_method`. |
| `logName` | Organization-level Data Access log path (`organizations/<org-id>/logs/cloudaudit.googleapis.com%2Fdata_access`). |
| `timestamp` | Authentication timestamp to correlate against immediately following GCP IAM, Secret Manager, or Compute operations. |

### What to Investigate

1. Check `is_suspicious` and `is_second_factor` inside `protoPayload.metadata.event[].parameter[]`, and verify `callerIp` against the user's normal corporate/VPN IP history.
2. Pivot on `principalEmail` and `callerIp` across GCP project/org Cloud Audit Logs for rapid post-login reconnaissance ([SearchAllIamPolicies](/events/gcp-cloudasset-searchalliampolicies/), [ListSecrets](/events/gcp-secretmanagerservice-listsecrets/)) or credential abuse.
3. Check for companion Workspace administrative tampering immediately following login: [GRANT_ADMIN_PRIVILEGE](/events/gcp-workspace-admin-grant-privilege/) and [2SV disablement / Domain-Wide Delegation](/events/gcp-workspace-admin-2sv-and-dwd/).
4. If compromised, reset sign-in cookies and revoke OAuth tokens in the Google Admin Console alongside rotating any newly created GCP service account keys.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` completes a Google Workspace / Cloud Identity sign-in (`loginSuccess`) flagged `is_suspicious: true` without a second factor (`is_second_factor: false`) from external IP `203.0.113.66`. Exact `metadata.event[].parameter[]` serialization remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "requestAttributes": {
        "time": "2026-04-16T10:01:12.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "login.googleapis.com",
    "methodName": "google.login.LoginService.loginSuccess",
    "resourceName": "organizations/100000000001",
    "metadata": {
      "@type": "type.googleapis.com/ccc_hosted_reporting.ActivityProto",
      "activityId": {
        "uniqQualifier": "7109283746519283746",
        "timeUsec": "1776333672110000"
      },
      "event": [
        {
          "eventName": "login_success",
          "eventType": "login",
          "parameter": [
            {
              "name": "login_type",
              "value": "google_password",
              "type": "TYPE_STRING"
            },
            {
              "name": "is_suspicious",
              "boolValue": true,
              "type": "TYPE_BOOL"
            },
            {
              "name": "is_second_factor",
              "boolValue": false,
              "type": "TYPE_BOOL"
            }
          ]
        }
      ]
    },
    "status": {}
  },
  "insertId": "evt030000000001",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "method": "google.login.LoginService.loginSuccess",
      "service": "login.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:01:12.240000Z",
  "severity": "INFO",
  "logName": "organizations/100000000001/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T10:01:13.010000Z"
}
```

### Sources

- [Google Cloud: Google Workspace Audit Logs in Cloud Logging](https://cloud.google.com/logging/docs/audit/gsuite-audit)
- [Google Workspace Admin SDK: Login audit log events](https://developers.google.com/admin-sdk/reports/v1/appendix/activity/login)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
