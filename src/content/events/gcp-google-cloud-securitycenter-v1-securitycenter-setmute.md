---
title: google.cloud.securitycenter.v1.SecurityCenter.SetMute
description: "Changes the mute state of an individual Security Command Center finding."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: GCP
service: GCP - Security Command Center
tags: ["GCP", "Security Command Center"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact v1 vs v2 SecurityCenter.SetMute response fields await lab capture."
---

### Event

`google.cloud.securitycenter.v1.SecurityCenter.SetMute` (and `v2` equivalents on Security Command Center v2 endpoints) changes the `mute` state (`MUTED`, `UNMUTED`, `UNDEFINED`) of an individual Security Command Center finding. Muting hides a finding from default console queries without deleting the finding, changing its `state` (`ACTIVE`), or disabling the underlying Event Threat Detection / Security Health Analytics detector.

### Security Context

Unauthorized muting of high-severity threat findings impairs SOC triage and security-tool alerting workflows (`T1685`). Depending on how Pub/Sub continuous exports and SIEM connectors filter findings (`mute!="MUTED"`), muting can suppress downstream ticket creation even though the finding remains queryable in SCC. Analysts also mute known false positives routinely, so caller authorization and finding context must be verified.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_WRITE`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: securitycenter.googleapis.com` and `protoPayload.methodName: google.cloud.securitycenter.v1.SecurityCenter.SetMute` (or `v2` for regional SCC v2 calls). **Critical blind spot:** `SetMute` is a `DATA_WRITE` Data Access event and is **disabled by default** — you must explicitly enable `DATA_WRITE` audit logs for `securitycenter.googleapis.com` at the organization/folder/project level and hold `roles/logging.privateLogViewer` to view them.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity muting or unmuting the SCC finding. |
| `protoPayload.resourceName` | Exact finding path (`organizations/{org}/sources/{src}/findings/{finding}`). |
| `protoPayload.request.mute`, `protoPayload.response.mute` | Requested and resulting mute state (`MUTED` vs. `UNMUTED`). |
| `protoPayload.response.category`, `protoPayload.response.severity`, `protoPayload.response.state` | Finding category, severity (`CRITICAL`/`HIGH`), and active state (`ACTIVE` even when muted). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `securitycenter.findings.setMute` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `resource.labels.organization_id`, `timestamp`, `logName` | Parent org/folder/project scope, event time, and Data Access stream. |

### What to Investigate

1. Confirm the caller is an authorized security analyst and verify the muted finding's category, severity, affected resource, and underlying threat details in Security Command Center.
2. Check for bursts of `SetMute`, `BulkMuteFindings`, or mute-rule creation ([SecurityCenter.CreateMuteConfig](/events/gcp-securitycenter-createmuteconfig/)) from the same caller, as well as organization-level SCC tampering ([securitycenter.settings.update](/events/gcp-securitycenter-settings-update/)).
3. Review Pub/Sub notification filters and SIEM ingestion queries to confirm whether muted findings are still forwarded to your detection pipeline.
4. Pivot on the finding's underlying compromised principal or resource in Cloud Audit Logs — attackers often mute Event Threat Detection alerts (such as `Persistence: IAM Anomalous Grant` or `Defense Evasion: Cloud Logging Tampering`) right after triggering them.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` mutes a `HIGH`-severity `ACTIVE` organization-scoped Security Command Center finding. A placeholder category (`SYNTHETIC_FINDING`) is used and no prior intrusion chain is assumed. Exact v1/v2 `Finding` response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.scc.findings.set-mute invocation-id/90000000000000000000001111110001 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T13:51:48.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "securitycenter.googleapis.com",
    "methodName": "google.cloud.securitycenter.v1.SecurityCenter.SetMute",
    "authorizationInfo": [
      {
        "resource": "organizations/555123456789/sources/100000000000000000111/findings/0123456789abcdef0123456789abcdef",
        "permission": "securitycenter.findings.setMute",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "organizations/555123456789/sources/100000000000000000111/findings/0123456789abcdef0123456789abcdef",
    "request": {
      "@type": "type.googleapis.com/google.cloud.securitycenter.v1.SetMuteRequest",
      "name": "organizations/555123456789/sources/100000000000000000111/findings/0123456789abcdef0123456789abcdef",
      "mute": "MUTED"
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.securitycenter.v1.Finding",
      "name": "organizations/555123456789/sources/100000000000000000111/findings/0123456789abcdef0123456789abcdef",
      "parent": "organizations/555123456789/sources/100000000000000000111",
      "category": "SYNTHETIC_FINDING",
      "state": "ACTIVE",
      "severity": "HIGH",
      "mute": "MUTED",
      "muteUpdateTime": "2026-04-15T13:51:48.321987Z"
    }
  },
  "insertId": "evt001111110001",
  "resource": {
    "type": "organization",
    "labels": {
      "organization_id": "555123456789"
    }
  },
  "timestamp": "2026-04-15T13:51:48.421987Z",
  "severity": "INFO",
  "logName": "organizations/555123456789/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-15T13:51:48.821987Z"
}
```

### Sources

- [Security Command Center: Mute Individual Findings](https://docs.cloud.google.com/security-command-center/docs/mute-individual-findings)
- [Security Command Center: Managing Mute Rules](https://docs.cloud.google.com/security-command-center/docs/how-to-mute-findings)
- [Security Command Center Audit Logging](https://docs.cloud.google.com/security-command-center/docs/audit-logging)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
