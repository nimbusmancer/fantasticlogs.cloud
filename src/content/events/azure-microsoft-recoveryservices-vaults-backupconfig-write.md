---
title: Microsoft.RecoveryServices/vaults/backupconfig/write
description: "Modifies Azure Recovery Services vault backup security configuration, including disabling soft-delete protection or security PIN requirements."
tactics:
  - impact
techniques:
  - T1490
csp: Azure
service: Azure - Backup
tags: ["Azure", "Backup", "Ransomware"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log sub-resource path (backupconfig/vaultconfig) and properties serialization await lab capture."
---

### Event

Updates security and storage protection settings on an Azure Recovery Services vault (`Microsoft.RecoveryServices/vaults/backupconfig/write`, sub-resource `backupconfig/vaultconfig`). High-impact toggles include disabling `softDeleteFeatureState` (`Enabled` -> `Disabled` where not locked to REST `AlwaysON` / CLI `AlwaysOn`) or weakening `enhancedSecurityState` (hybrid MARS/MABS/DPM Security PIN controls; note that Multi-User Authorization [MUA] is configured separately via a Resource Guard under `Microsoft.DataProtection/resourceGuards`) that prevent immediate permanent destruction of VM, SQL, and Azure Files backups.

### Security Context

Disabling soft-delete on an Azure Recovery Services vault is the textbook cloud ransomware anti-recovery precursor immediately preceding `backupProtectedItems/delete` (`T1490`), achieving cross-cloud parity with AWS S3 Object Lock bypass and GCP Cloud Storage `softDeletePolicy` weakening. When soft-delete is enabled, deleted backup items remain recoverable for 14+ days; turning it off lets an adversary immediately delete and purge backups permanently. Because production Recovery Services vaults should enable immutable vaults and `AlwaysOn`/`AlwaysON` soft-delete and never disable soft-delete ad-hoc, **any** `backupconfig/write` weakening protection on a production vault is a critical ransomware alert.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.RecoveryServices/vaults/backupconfig/write` (also monitor `Microsoft.RecoveryServices/vaults/write` for immutability or Resource Guard changes). Inspect the live vault configuration (`az backup vault backup-properties show`) because `AzureActivity` omits the modified JSON body.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Modifies Recovery Services vault soft-delete and security settings (`Microsoft.RecoveryServices/vaults/backupconfig/write`). |
| `caller` | Principal modifying backup protections; confirm against approved backup-admin change tickets immediately. |
| `resourceId` | Full ARM path naming the targeted Recovery Services vault (`.../backupconfig/vaultconfig`). |
| `claims.ipaddr` | Source IP issuing the change; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`—locked `AlwaysOn` vaults reject disablement). |
| `correlationId` | Correlates soft-delete disablement with immediately following `backupProtectedItems/delete` bursts. |

### What to Investigate

1. Run `az backup vault backup-properties show` to confirm `softDeleteFeatureState` (`Disabled` vs. `Enabled`/`AlwaysOn`) and `enhancedSecurityState`.
2. Immediately search `AzureActivity` for follow-on [backup protected item deletions](/events/azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete/), [resource lock deletions](/events/azure-microsoft-authorization-locks-delete/), [Key Vault SecretPurge](/events/azure-microsoft-keyvault-vaults-secrets-purge/), [VM deletions](/events/azure-microsoft-compute-virtualmachines-delete/), or [storage account deletions](/events/azure-microsoft-storage-storageaccounts-delete/).
3. Re-enable soft-delete immediately and lock it to `AlwaysOn` (`--soft-delete-feature-state AlwaysOn`) alongside Azure Backup **Immutable Vaults** and **Multi-User Authorization (Resource Guard)** so no single compromised admin can destroy backups.
4. Revoke the caller's sessions and check for broader subscription compromise.

### Sample Event

**Synthetic scenario.** Draco modifies `backupconfig/vaultconfig` on `rsv-prod-backups` via Azure CLI to disable soft-delete prior to wiping protected items. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.RecoveryServices/vaults/backupconfig/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-prod-backups/providers/Microsoft.RecoveryServices/vaults/rsv-prod-backups/backupconfig/vaultconfig"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "uti": "rsvCfg013ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000121",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000122",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:54:12.3184920Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000123",
  "operationName": {
    "value": "Microsoft.RecoveryServices/vaults/backupconfig/write",
    "localizedValue": "Update Backup Resource Vault Config"
  },
  "resourceGroupName": "rg-prod-backups",
  "resourceProviderName": {
    "value": "Microsoft.RecoveryServices",
    "localizedValue": "Microsoft.RecoveryServices"
  },
  "resourceType": {
    "value": "Microsoft.RecoveryServices/vaults/backupconfig",
    "localizedValue": "Microsoft.RecoveryServices/vaults/backupconfig"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-prod-backups/providers/Microsoft.RecoveryServices/vaults/rsv-prod-backups/backupconfig/vaultconfig",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:54:13.0041928Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-prod-backups/providers/Microsoft.RecoveryServices/vaults/rsv-prod-backups/backupconfig/vaultconfig",
    "message": "Microsoft.RecoveryServices/vaults/backupconfig/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Backup REST API: Backup Resource Vault Configs - Update](https://learn.microsoft.com/en-us/rest/api/backup/backup-resource-vault-configs/update)
- [Soft delete for Azure Backup](https://learn.microsoft.com/en-us/azure/backup/soft-delete-virtual-machines)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
