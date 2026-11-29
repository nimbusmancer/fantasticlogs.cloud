---
title: SecurityCenter.CreateMuteConfig
description: "Creates an automatic Security Command Center mute rule suppressing future matching findings."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: GCP
service: GCP - Security Command Center
tags: ["GCP", "Security Command Center"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact v1 vs v2 CreateMuteConfig audit fields await lab capture."
---

### Event

`google.cloud.securitycenter.v1.SecurityCenter.CreateMuteConfig` (and `v2` `google.cloud.securitycenter.v2.SecurityCenter.CreateMuteConfig`) creates a persistent Security Command Center mute rule (`filter`) at organization, folder, or project scope. Every future finding matching `muteConfig.filter` is automatically marked `MUTED` upon creation (with `DYNAMIC` rules continuously updating mute states as findings change).

### Security Context

Unlike one-off finding muting ([google.cloud.securitycenter.v1.SecurityCenter.SetMute](/events/gcp-google-cloud-securitycenter-v1-securitycenter-setmute/)), creating a broad mute rule silently suppresses **all future alerts** matching an attacker's project, resource, or Event Threat Detection categories (such as `Persistence: IAM Anomalous Grant` or `Initial Access: Brute Force`) before SOC analysts ever see them (`T1685`, GCP parity with AWS `guardduty:CreateFilter` with `ARCHIVE`). Security engineering also creates legitimate mute rules for accepted risks, so audit `muteConfig.filter` closely.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: securitycenter.googleapis.com` and `protoPayload.methodName: google.cloud.securitycenter.v1.SecurityCenter.CreateMuteConfig` (also monitor `v2.SecurityCenter.CreateMuteConfig` and `UpdateMuteConfig`). Admin Activity logs are always enabled in `_Required` at the parent organization, folder, or project scope.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity creating the automatic SCC mute rule. |
| `protoPayload.resourceName`, `protoPayload.request.parent` | Scope where the mute rule applies (`organizations/*`, `folders/*`, or `projects/*`). |
| `protoPayload.request.muteConfig.filter`, `protoPayload.response.filter` | Finding match expression — watch for filters targeting specific projects, `severity="CRITICAL"`, or Event Threat Detection categories (`category:*`). |
| `protoPayload.request.muteConfig.description` | Caller-supplied justification text. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `securitycenter.muteconfigs.create` permission and outcome. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/API client string, and creation time. |

### What to Investigate

1. Confirm the outcome and inspect `muteConfig.filter` — broad wildcards, entire production projects, or threat-detection categories (`ETD` / `Persistence` / `Defense Evasion` / `Exfiltration`) are high-severity tampering signals.
2. Query Security Command Center explicitly including `mute="MUTED"` for every finding muted by this rule since `timestamp`.
3. Check for companion SCC tampering ([google.cloud.securitycenter.v1.SecurityCenter.SetMute](/events/gcp-google-cloud-securitycenter-v1-securitycenter-setmute/), [SecurityCenter.UpdateOrganizationSettings](/events/gcp-securitycenter-settings-update/)) and Cloud Logging suppression ([logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/), [SetIamPolicy (auditConfigs)](/events/gcp-resourcemanager-setiampolicy-auditconfigs/)).
4. Delete unauthorized mute rules immediately and verify downstream SIEM exports alert on SCC Admin Activity events.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates organization-level mute rule `suppress-prod-etd-noise` filtering for `resource.project_display_name="fantasticlogs-prod" AND finding_class="THREAT"`, automatically muting all future threat findings in that project. Subsequent muted findings are not shown in this creation event alone. Exact v1/v2 `CreateMuteConfig` response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.scc.muteconfigs.create invocation-id/90000000000000000000020000000027 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T11:02:19.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "securitycenter.googleapis.com",
    "methodName": "google.cloud.securitycenter.v1.SecurityCenter.CreateMuteConfig",
    "authorizationInfo": [
      {
        "resource": "organizations/555123456789",
        "permission": "securitycenter.muteconfigs.create",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "organizations/555123456789/muteConfigs/suppress-prod-etd-noise",
    "request": {
      "@type": "type.googleapis.com/google.cloud.securitycenter.v1.CreateMuteConfigRequest",
      "parent": "organizations/555123456789",
      "muteConfigId": "suppress-prod-etd-noise",
      "muteConfig": {
        "description": "Suppress noisy threat alerts during migration",
        "filter": "resource.project_display_name=\"fantasticlogs-prod\" AND finding_class=\"THREAT\""
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.securitycenter.v1.MuteConfig",
      "name": "organizations/555123456789/muteConfigs/suppress-prod-etd-noise",
      "description": "Suppress noisy threat alerts during migration",
      "filter": "resource.project_display_name=\"fantasticlogs-prod\" AND finding_class=\"THREAT\"",
      "createTime": "2026-04-16T11:02:19.250000Z",
      "updateTime": "2026-04-16T11:02:19.250000Z"
    }
  },
  "insertId": "evt020000000027",
  "resource": {
    "type": "organization",
    "labels": {
      "organization_id": "555123456789"
    }
  },
  "timestamp": "2026-04-16T11:02:19.310000Z",
  "severity": "NOTICE",
  "logName": "organizations/555123456789/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T11:02:19.610000Z"
}
```

### Sources

- [Security Command Center API: organizations.muteConfigs.create](https://docs.cloud.google.com/security-command-center/docs/reference/rest/v1/organizations.muteConfigs/create)
- [Security Command Center: Mute Findings with Mute Rules](https://docs.cloud.google.com/security-command-center/docs/how-to-mute-findings)
- [Security Command Center Audit Logging](https://docs.cloud.google.com/security-command-center/docs/audit-logging)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
