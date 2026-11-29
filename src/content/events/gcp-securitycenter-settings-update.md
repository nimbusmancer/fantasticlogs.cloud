---
title: SecurityCenter.UpdateOrganizationSettings (deprecated)
description: "Updates legacy Security Command Center organization settings through a deprecated v1 API."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: GCP
service: GCP - Security Command Center
tags: ["GCP", "Security Command Center"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; legacy UpdateOrganizationSettings audit fields await lab capture."
---

### Event

`google.cloud.securitycenter.v1.SecurityCenter.UpdateOrganizationSettings` is a deprecated v1 API that modifies organization-level Security Command Center settings, including `enableAssetDiscovery` and `assetDiscoveryConfig` (`inclusionMode: INCLUDE_ONLY` / `EXCLUDE` and `projectIds`). It affects legacy SCC asset discovery only and is not a global kill switch for modern Event Threat Detection, Security Health Analytics, or SCC v2 service settings.

### Security Context

Unauthorized exclusion of a production project from Security Command Center asset discovery or tampering with org-level SCC settings can impair security posture visibility (`T1685`), and even attempted calls to deprecated SCC control endpoints warrant investigation as potential defense-impairment activity. Verify which SCC services and detectors remain active in your organization rather than assuming all threat detection stopped.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: securitycenter.googleapis.com` and `protoPayload.methodName: google.cloud.securitycenter.v1.SecurityCenter.UpdateOrganizationSettings`. Logged at the **organization** scope (`organizations/{org}/logs/cloudaudit.googleapis.com%2Factivity`). Admin Activity logs are always enabled in `_Required`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying organization-level SCC settings. |
| `protoPayload.resourceName`, `resource.labels.organization_id` | Target GCP organization (`organizations/{org}/organizationSettings`). |
| `protoPayload.request.organizationSettings.enableAssetDiscovery` | Whether legacy asset discovery was toggled on or off. |
| `protoPayload.request.organizationSettings.assetDiscoveryConfig` | Project exclusion/inclusion list (`inclusionMode`, `projectIds`) — watch for sensitive projects added under `EXCLUDE`. |
| `protoPayload.request.updateMask` | Settings properties targeted by the patch. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `securitycenter.organizationsettings.update` permission and any failure/deprecation error status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, client string, and modification time. |

### What to Investigate

1. Confirm the outcome and verify actor, excluded `projectIds`, `inclusionMode`, and timing against approved Security Command Center administration.
2. Check modern Security Command Center service settings (`securitycentermanagement.googleapis.com`), Event Threat Detection / Security Health Analytics module enablement states, and mute rules ([SecurityCenter.CreateMuteConfig](/events/gcp-securitycenter-createmuteconfig/) / [google.cloud.securitycenter.v1.SecurityCenter.SetMute](/events/gcp-google-cloud-securitycenter-v1-securitycenter-setmute/)).
3. Inspect Cloud Audit Logs inside any newly excluded project (`fantasticlogs-prod`) for concurrent compromise activity.
4. Confirm whether any independent CSPM or SIEM alerting remains active for the targeted organization and projects.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls the deprecated `UpdateOrganizationSettings` API to exclude `fantasticlogs-prod` in `assetDiscoveryConfig` while leaving `enableAssetDiscovery: true`. Because this is a deprecated setting, current SCC v2 / ETD detector status must be checked separately. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-api-python-client/2.154.0 (gzip)",
      "requestAttributes": {
        "time": "2026-04-15T13:58:18.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "securitycenter.googleapis.com",
    "methodName": "google.cloud.securitycenter.v1.SecurityCenter.UpdateOrganizationSettings",
    "authorizationInfo": [
      {
        "resource": "organizations/555123456789/organizationSettings",
        "permission": "securitycenter.organizationsettings.update",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "organizations/555123456789/organizationSettings",
    "request": {
      "@type": "type.googleapis.com/google.cloud.securitycenter.v1.UpdateOrganizationSettingsRequest",
      "organizationSettings": {
        "name": "organizations/555123456789/organizationSettings",
        "enableAssetDiscovery": true,
        "assetDiscoveryConfig": {
          "projectIds": [
            "fantasticlogs-prod"
          ],
          "inclusionMode": "EXCLUDE"
        }
      },
      "updateMask": "assetDiscoveryConfig"
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.securitycenter.v1.OrganizationSettings",
      "name": "organizations/555123456789/organizationSettings",
      "enableAssetDiscovery": true,
      "assetDiscoveryConfig": {
        "projectIds": [
          "fantasticlogs-prod"
        ],
        "inclusionMode": "EXCLUDE"
      }
    }
  },
  "insertId": "evt010000000100",
  "resource": {
    "type": "organization",
    "labels": {
      "organization_id": "555123456789"
    }
  },
  "timestamp": "2026-04-15T13:58:18.421987Z",
  "severity": "NOTICE",
  "logName": "organizations/555123456789/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T13:58:18.821987Z"
}
```

### Sources

- [Security Command Center API: organizations.updateOrganizationSettings](https://docs.cloud.google.com/security-command-center/docs/reference/rest/v1/organizations/updateOrganizationSettings)
- [Security Command Center: OrganizationSettings Resource](https://docs.cloud.google.com/security-command-center/docs/reference/rest/v1/OrganizationSettings)
- [Security Command Center Audit Logging](https://docs.cloud.google.com/security-command-center/docs/audit-logging)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
