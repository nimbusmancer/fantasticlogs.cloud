---
title: "Register Connector / Update Synchronization (Entra Connect Hybrid Sync)"
description: "Registers a new Microsoft Entra Pass-Through Authentication (PTA) or Cloud Sync connector, or modifies Entra Connect hybrid identity synchronization."
tactics:
  - defense-impairment
  - persistence
  - credential-access
techniques:
  - T1556.007
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Hybrid", "Entra Connect"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; Entra Audit exact modifiedProperties for Register connector and PTA events await lab capture."
---

### Event

Records registration of a new Microsoft Entra Pass-Through Authentication (PTA) or Cloud Sync provisioning connector (`activityDisplayName: Register connector` under `category: ResourceManagement`) or enabling/modifying hybrid directory synchronization settings (companion activities include `Enable passthrough authentication` / `Disable passthrough authentication` under `category: DirectoryManagement`, `Set directory feature on tenant`, `Change user password` / `Update user` executed by `On-Premises Directory Synchronization Service Account`, and Seamless SSO `AZUREADSSOACC` key updates).

### Security Context

Hybrid identity synchronization components are Tier-0 crown jewels bridging on-premises Active Directory and Microsoft Entra ID (`T1556.007` — Hybrid Identity). A Global Administrator or Hybrid Identity Administrator who registers a rogue Pass-Through Authentication connector (`Register connector`) on an attacker-controlled Windows host—or injects a malicious DLL into an existing PTA agent—can intercept plaintext passwords for every synced user logging into Entra ID and accept any arbitrary password as valid. Similarly, tampering with Seamless SSO (`AZUREADSSOACC` Kerberos decryption key) or abusing the `On-Premises Directory Synchronization Service Account` (`Sync_*`) enables silent cloud account takeover (for example, resetting synced users' `immutableId` or passwords). Because new PTA/Cloud Sync connectors are deployed rarely during planned identity infrastructure builds, every `Register connector` and `Enable passthrough authentication` event deserves immediate Tier-0 verification.

### Log Source

Microsoft Entra directory audit logs: monitor `activityDisplayName: Register connector` (`category: ResourceManagement`) for PTA and Cloud Sync agent enrollment, plus `Enable passthrough authentication`, `Disable passthrough authentication`, `Set directory feature on tenant`, and actions initiated by `On-Premises Directory Synchronization Service Account` under `category: DirectoryManagement`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Captures hybrid authentication/sync connector enrollment (`Register connector`) and PTA/sync toggle activities (`Enable passthrough authentication`). |
| `initiatedBy.user.userPrincipalName` | Global or Hybrid Identity Administrator registering the new connector; verify against approved IAM infrastructure tickets. |
| `initiatedBy.user.ipAddress` | Source IP registering the hybrid connector; alert immediately on non-corporate or external VPS IPs. |
| `targetResources[].displayName` | Hostname (`MachineName`) and object ID of the newly registered PTA or Provisioning connector host. |
| `targetResources[].modifiedProperties` | Records connector host attributes such as `MachineName`, `ExternalIp`, `Feature` (`PassthroughAuthentication` vs. `Provisioning`), and `Status`. |
| `correlationId` | Correlates rogue connector registration with companion `Set domain authentication` or `Enable passthrough authentication` events. |

### What to Investigate

1. Verify the `MachineName` and `ExternalIp` inside `targetResources[].modifiedProperties` against your authorized on-premises Entra Connect / PTA server inventory—any unrecognized hostname or cloud VPS IP is a critical Tier-0 compromise.
2. Check whether Pass-Through Authentication (`Enable passthrough authentication`) or Seamless SSO was newly enabled alongside `Register connector`, and inspect [domain federation changes](/events/azure-set-federation-settings-on-domain/) and [Conditional Access modifications](/events/azure-update-conditional-access-policy/).
3. Audit `AuditLogs` for unusual writes by `On-Premises Directory Synchronization Service Account` (such as `ImmutableId` swaps targeting cloud/hybrid VIP accounts) and inspect on-premises AD for `AZUREADSSOACC` Kerberos key changes or DCSync on the Entra Connect server.
4. Decommission unauthorized PTA connectors immediately, isolate the compromised host, and rotate all potentially intercepted synced-user passwords and Kerberos keys.

### Sample Event

**Synthetic scenario.** Draco registers an unauthorized Pass-Through Authentication connector on an unrecognized Windows host (`WIN-PTA-ROGUE01`) from external IP `203.0.113.66`. Exact `loggedByService` and `modifiedProperties` keys remain unverified against a live lab capture.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000400000191_8E4F1_50918273",
  "category": "ResourceManagement",
  "correlationId": "90000000-0000-4000-8000-000400000191",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Register connector",
  "activityDateTime": "2026-04-15T20:20:18.4192084Z",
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
      "id": "60000000-0000-4000-8000-000066001101",
      "displayName": "WIN-PTA-ROGUE01",
      "type": "Other",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "MachineName",
          "oldValue": "[]",
          "newValue": "[\"WIN-PTA-ROGUE01\"]"
        },
        {
          "displayName": "ExternalIp",
          "oldValue": "[]",
          "newValue": "[\"203.0.113.66\"]"
        },
        {
          "displayName": "Feature",
          "oldValue": "[]",
          "newValue": "[\"PassthroughAuthentication\"]"
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WindowsPowerShell/5.1.20348"
    }
  ]
}
```

### Sources

- [Microsoft Entra Pass-through Authentication: Security deep dive](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/tshoot-connect-pass-through-authentication)
- [Microsoft Entra Connect: Troubleshoot Seamless Single Sign-On](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/tshoot-connect-sso)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1556.007](https://attack.mitre.org/techniques/T1556/007/)
