---
title: Update Named Location
description: "Updates an Entra Conditional Access named network/location definition."
tactics:
  - defense-impairment
techniques:
  - T1556.009
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Conditional Access"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; ipRanges and isTrusted modifiedProperties serialization await lab capture."
---

### Event

Changes an IP-based or country-based Conditional Access named location. Marking an IP location trusted (`isTrusted: true`) can affect policies that include/exclude trusted locations and Entra ID Protection risk calculations. It does not automatically exempt every sign-in from MFA; impact depends on actual policy references and the public source address Entra evaluates.

### Security Context

Unauthorized expansion of a trusted location (for example, adding an attacker-controlled `/32` IP or flipping `isTrusted` to `true`) can weaken Conditional Access authentication controls (`T1556.009`). Approved corporate-egress changes are also common. An address being listed is not proof of an attacker-controlled route or successful access.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: Conditional Access`, `category: Policy`), illustrated with `activityDisplayName: Update named location`. Match `result`, actor, and target IDs. Microsoft Graph-style exports and Azure Monitor `AuditLogs` wrappers differ; exact modified-property and `additionalDetails` serialization still needs captured-log validation.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Named location edit (`Update named location` vs. `Add named location` / `Delete named location`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying the named location; verify Conditional Access or Security Administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; flag when matching newly added CIDR ranges. |
| `targetResources[].id` | Named location GUID paired with `targetResources[].displayName`. |
| `targetResources[].modifiedProperties` | Captures before/after `ipRanges` CIDR blocks and `isTrusted` boolean transitions. |
| `correlationId` | Correlates named-location edits with companion Conditional Access policy updates or sign-ins. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved network change ticket.
2. Compare old/new `ipRanges` CIDRs and `isTrusted` status and verify ownership of any newly added IP blocks.
3. Identify [Conditional Access policies](/events/azure-update-conditional-access-policy/) referencing this location ID or `AllTrusted` locations, including whether the location is included or excluded.
4. Correlate observed public source IP, proxy/VPN behavior, and sign-in policy results.

### Sample Event

**Synthetic scenario.** The sample adds 203.0.113.66/32 and changes isTrusted from false to true. The previous definition was not marked trusted; actual dependent policy behavior is absent.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000100011111_2B4D8_82148710",
  "category": "Policy",
  "correlationId": "90000000-0000-4000-8000-000100011111",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update named location",
  "activityDateTime": "2026-04-15T18:18:23.7218042Z",
  "loggedByService": "Conditional Access",
  "operationType": "Update",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "30000000-0000-4000-8000-001010011010",
      "displayName": "Draco Malfoy",
      "userPrincipalName": "draco@fantasticlogs.cloud",
      "ipAddress": "203.0.113.66"
    }
  },
  "targetResources": [
    {
      "id": "60000000-0000-4000-8000-000011101101",
      "displayName": "Corporate-Office-Egress",
      "type": "Other",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "ipRanges",
          "oldValue": "[{\"@odata.type\":\"#microsoft.graph.iPv4CidrRange\",\"cidrAddress\":\"198.51.100.0/24\"}]",
          "newValue": "[{\"@odata.type\":\"#microsoft.graph.iPv4CidrRange\",\"cidrAddress\":\"198.51.100.0/24\"},{\"@odata.type\":\"#microsoft.graph.iPv4CidrRange\",\"cidrAddress\":\"203.0.113.66/32\"}]"
        },
        {
          "displayName": "isTrusted",
          "oldValue": "[false]",
          "newValue": "[true]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"ipRanges, isTrusted\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
  ]
}
```

### Sources

- [Microsoft Entra: Using the location condition in a Conditional Access policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1556.009](https://attack.mitre.org/techniques/T1556/009/)
