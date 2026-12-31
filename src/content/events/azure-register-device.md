---
title: Add Device (Entra ID Device Registration)
description: "Registers or joins a new device object in Microsoft Entra ID, enabling Primary Refresh Token (PRT) issuance and device-bound authentication persistence."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.005
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Device Registration"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Entra audit activities reference & Device management docs; MITRE ATT&CK v19.1). Sample is synthetic; Core Directory Add device modifiedProperties serialization awaits lab capture."
---

### Event

Creates a new device object in Microsoft Entra ID via Entra Registered (`Workplace`), Entra Joined (`AzureAd`), or Hybrid Entra Joined (`ServerAd`) enrollment. When a user registers or joins a device, Entra ID issues a device certificate and Primary Refresh Token (PRT) bound to the device's transport/signing keys, allowing seamless silent authentication across cloud applications.

### Security Context

Rogue device registration is a classic cloud persistence and Conditional Access bypass technique (`T1098.005`). By default in many tenants, any user can join or register up to 50 devices; an attacker who compromises a user's credentials or OAuth tokens (or conducts device-code phishing) can programmatically register a synthetic device (for example, using ROADtools / `roadtx` or `AADInternals`) to mint a durable PRT, persist beyond password resets or standard session revocations, and satisfy weak Conditional Access rules that check only for registered devices rather than Intune-compliant devices. Legitimate laptop onboarding, BYOD enrollment, and Intune Autopilot workflows emit this event frequently.

### Log Source

Microsoft Entra directory audit logs (`category: Device`). **Important `loggedByService` distinction:** `activityDisplayName: "Add device"` (plus `Update device`, `Add registered owner to device`, and `Add registered users to device`) is logged strictly by `loggedByService: "Core Directory"`, whereas `loggedByService: "Device Registration Service"` logs `"Register device"` (plus `Unregister device`, `Pre-create device`, `Delete pre-created device`, and `Recover device local administrator password`). Do **not** filter `AuditLogs` on `LoggedByService == "Device Registration Service" and OperationName == "Add device"`—monitor both `Add device` (`Core Directory`) and `Register device` (`Device Registration Service`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Identifies creation/registration of an Entra device object (`Add device` under `Core Directory`; monitor companion `Register device` under `Device Registration Service`). |
| `initiatedBy.user.userPrincipalName` | User registering or joining the device (or `initiatedBy.app.displayName` for service-driven hybrid joins). |
| `initiatedBy.user.ipAddress` | Source IP performing device enrollment; correlate with sign-in logs for `Device Registration Service` (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`). |
| `targetResources[].id` | Newly created Entra `Device` object ID paired with `targetResources[].displayName`. |
| `targetResources[].modifiedProperties` | Captures `DeviceId`, `DeviceOSType`, `DeviceOSVersion`, `DeviceTrustType` (`Workplace` vs. `AzureAd`), `IsManaged`, and `IsCompliant`. |
| `correlationId` | Links device creation to subsequent `Add registered owner to device` and non-interactive PRT sign-ins. |

### What to Investigate

1. Check `DeviceTrustType`, `DeviceOSType`, and `displayName` inside `targetResources[].modifiedProperties`; synthetic Linux/Windows hostnames or unusual `Workplace`/`AzureAd` enrollments for privileged accounts warrant immediate verification.
2. Pivot to [interactive user sign-ins](/events/azure-entra-signinlogs-interactive/) targeting `Microsoft Device Registration Client` or `Device Registration Service` (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`) around the same timestamp to verify MFA satisfaction and source IP.
3. Track the new `DeviceId` across [non-interactive user sign-ins](/events/azure-entra-signinlogs-noninteractive/) (`properties.deviceDetail.deviceId`) to detect immediate PRT issuance and silent ARM/Graph token redemption.
4. Confirm whether the device is Intune-managed (`IsManaged: true`) and compliant, and review tenant device-join restrictions and MFA-for-device-registration Conditional Access policies.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy joining a new non-managed Windows device (`DESKTOP-DRACO99`) as an Entra-joined (`AzureAd`) device from an external IP address.

Exact field presence and `modifiedProperties` attribute casing remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000101_5C7E2_31094812",
  "category": "Device",
  "correlationId": "90000000-0000-4000-8000-000200000101",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add device",
  "activityDateTime": "2026-04-15T17:44:02.6152019Z",
  "loggedByService": "Core Directory",
  "operationType": "Add",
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
      "id": "50000000-0000-4000-8000-000000000778",
      "displayName": "DESKTOP-DRACO99",
      "type": "Device",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "DeviceId",
          "oldValue": "[]",
          "newValue": "[\"50000000-0000-4000-8000-000000000779\"]"
        },
        {
          "displayName": "DeviceOSType",
          "oldValue": "[]",
          "newValue": "[\"Windows\"]"
        },
        {
          "displayName": "DeviceOSVersion",
          "oldValue": "[]",
          "newValue": "[\"10.0.22631.0\"]"
        },
        {
          "displayName": "DeviceTrustType",
          "oldValue": "[]",
          "newValue": "[\"AzureAd\"]"
        },
        {
          "displayName": "IsManaged",
          "oldValue": "[]",
          "newValue": "[false]"
        },
        {
          "displayName": "IsCompliant",
          "oldValue": "[]",
          "newValue": "[false]"
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Dsreg/10.0 (Windows 10.0.22631)"
    }
  ]
}
```

### Sources

- [Microsoft Entra: Device management overview](https://learn.microsoft.com/en-us/entra/identity/devices/overview)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1098.005](https://attack.mitre.org/techniques/T1098/005/)
