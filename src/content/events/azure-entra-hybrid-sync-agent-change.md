---
title: "Add Agent / Update Synchronization (Entra Connect Hybrid Sync)"
description: "Registers a new Microsoft Entra Pass-Through Authentication (PTA) or Provisioning Agent, or modifies Entra Connect hybrid identity synchronization."
tactics:
  - defense-impairment
  - persistence
  - credential-access
techniques:
  - T1556
  - T1098.001
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Hybrid", "Entra Connect"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Entra Audit exact activityDisplayName and modifiedProperties for PTA Add agent and Entra Connect sync events await lab capture."
---

### Event

Records registration of a new Microsoft Entra Pass-Through Authentication (PTA) or Cloud Sync Provisioning Agent (`activityDisplayName: Add agent`), or modification of Entra Connect hybrid directory synchronization settings (companion activities include `Update agent`, `Set directory feature on tenant`, `Change user password` / `Update user` executed by `On-Premises Directory Synchronization Service Account`, and `Set-AzureADSSOForest` / Seamless SSO `AZUREADSSOACC` key updates).

### Security Context

Hybrid identity synchronization components are Tier-0 crown jewels bridging on-premises Active Directory and Microsoft Entra ID (`T1556`, `T1098.001`). A Global Administrator or Hybrid Identity Administrator who registers a rogue Pass-Through Authentication agent (`Add agent`) on an attacker-controlled Windows host—or injects a malicious DLL into an existing PTA agent—can intercept plaintext passwords for every synced user logging into Entra ID and accept any arbitrary password as valid! Similarly, tampering with Seamless SSO (`AZUREADSSOACC` Kerberos decryption key) or abusing the `On-Premises Directory Synchronization Service Account` (`Sync_*`) enables silent cloud account takeover (for example, resetting synced users' `immutableId` or passwords). Because new PTA/Cloud Sync agents are deployed rarely during planned identity infrastructure builds, **every** `Add agent` event deserves immediate Tier-0 verification.

### Log Source

Microsoft Entra directory audit logs (`category: DirectoryManagement`, `loggedByService: Core Directory` or `Authentication Methods` / `Provisioning`), with `activityDisplayName: Add agent` (also monitor `Update agent`, `Delete agent`, `Enable/Disable directory sync`, and actions initiated by `On-Premises Directory Synchronization Service Account`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Captures hybrid authentication/sync agent enrollment (`Add agent`, `Update agent`, or directory-sync toggle activities). |
| `initiatedBy.user.userPrincipalName` | Global or Hybrid Identity Administrator registering the new agent; verify against approved IAM infrastructure tickets. |
| `initiatedBy.user.ipAddress` | Source IP registering the hybrid agent; alert immediately on non-corporate or external VPS IPs! |
| `targetResources[].displayName` | Hostname (`MachineName`) and object ID of the newly registered PTA or Provisioning Agent host. |
| `targetResources[].modifiedProperties` | Records `MachineName`, `ExternalIp`, `Feature` (`PassthroughAuthentication` vs. `Provisioning`), and `Status`. |
| `correlationId` | Correlates rogue agent registration with companion `Set domain authentication` or `Enable Pass-Through Authentication` events. |

### What to Investigate

1. Verify the `MachineName` and `ExternalIp` inside `targetResources[].modifiedProperties` against your authorized on-premises Entra Connect / PTA server inventory—any unrecognized hostname or cloud VPS IP is a critical Tier-0 compromise.
2. Check whether Pass-Through Authentication or Seamless SSO was newly enabled alongside `Add agent`, and inspect [domain federation changes](/events/azure-set-federation-settings-on-domain/) and [Conditional Access modifications](/events/azure-update-conditional-access-policy/).
3. Audit `AuditLogs` for unusual writes by `On-Premises Directory Synchronization Service Account` (such as `ImmutableId` swaps targeting cloud/hybrid VIP accounts) and inspect on-premises AD for `AZUREADSSOACC` Kerberos key changes or DCSync on the Entra Connect server.
4. Decommission unauthorized PTA agents immediately, isolate the compromised host, and rotate all potentially intercepted synced-user passwords and Kerberos keys.

### Sample Event

**Synthetic scenario.** Draco registers an unauthorized Pass-Through Authentication agent on an unrecognized host (`WIN-PTA-ROGUE01`) from external IP `203.0.113.66`. Exact `loggedByService` and `modifiedProperties` keys remain unverified against a live lab capture.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000400000191_8E4F1_50918273",
  "category": "DirectoryManagement",
  "correlationId": "90000000-0000-4000-8000-000400000191",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add agent",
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
      "value": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)"
    }
  ]
}
```

### Sources

- [Microsoft Entra Pass-through Authentication: Security deep dive](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/tshoot-connect-pass-through-authentication)
- [Microsoft Entra Connect: Troubleshoot Seamless Single Sign-On](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/tshoot-connect-sso)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
