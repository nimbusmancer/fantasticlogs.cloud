---
title: Storage Analytics logging disabled
description: "Disables selected legacy Azure Storage Analytics logging categories."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
reviewNote: "Documentation reviewed: October 5, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

The former catalog label Microsoft.Storage/storageAccounts/stopLogging/action could not be verified in current Microsoft operation documentation. Legacy Storage Analytics logging is configured per service through service properties, such as Set Blob Service Properties. Azure Monitor diagnostic settings are a separate collection path.

### Security Context

Unauthorized disabling of active logging can impair cloud visibility (T1685.002). A legacy logging change does not prove all storage telemetry is disabled or delete historical logs. Approved migrations may turn off redundant collection.

### Log Source

No native Azure Activity Log event with the former stopLogging/action name was verified. Investigate actual service-property changes and logging configuration; Azure Monitor diagnostic-setting changes are separate ARM operations. The configuration summary below is not a detection fixture.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `service, documentedOperation` | Which storage service and documented configuration API are being discussed. |
| `logging.read, logging.write, logging.delete` | Illustrative disabled categories; not claimed native audit field names. |
| `logging.retentionPolicy` | Illustrative retention setting; historical records require separate inspection. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with the approved workflow.
2. Identify the actual API and storage service, and compare previous/new read, write, and delete logging flags.
3. Inspect Azure Monitor diagnostic settings, destinations, and historical Storage Analytics records independently.
4. Confirm a real collection gap and approved migration context; do not build a detection around the unverified stopLogging/action string.

### Sample Event

**Synthetic scenario.** The JSON is an explanatory configuration summary for disabling Blob Storage Analytics categories, not a native audit event or an executable REST request. The documented REST operation uses XML. This replaces the unsupported Activity Log example while preserving the page URL.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "illustrationType": "Configuration summary, not a native log or REST body",
  "service": "Azure Blob Storage",
  "documentedOperation": "Set Blob Service Properties",
  "logging": {
    "version": "1.0",
    "read": false,
    "write": false,
    "delete": false,
    "retentionPolicy": {
      "enabled": false
    }
  }
}
```

### Sources

- [Microsoft documentation](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage)
- [Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/storageservices/set-blob-service-properties)
- [Microsoft documentation](https://learn.microsoft.com/en-us/azure/storage/common/storage-analytics-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
