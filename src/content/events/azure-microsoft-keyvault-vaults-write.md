---
title: Microsoft.KeyVault/vaults/write
description: "Creates or updates an Azure Key Vault, including switching between Access Policy and Azure RBAC permission models, network rules, or soft-delete settings."
tactics:
  - defense-impairment
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
  - T1686.001
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault", "RBAC"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Key Vault Create Or Update & Update REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log request-body omission and ARM Change Analysis diffing for vaults/write await lab capture."
---

### Event

Creates a new Azure Key Vault or updates an existing vault (`Microsoft.KeyVault/vaults/write`), covering both full `PUT` creates/updates (`Vaults - Create Or Update`, emitted as `VaultPut` in Key Vault `AuditEvent` logs) and partial `PATCH` updates (`Vaults - Update`, emitted as `VaultPatch` in Key Vault `AuditEvent` logs). High-impact security toggles controlled by `vaults/write` include switching `enableRbacAuthorization` between legacy Vault Access Policies (`false`) and Azure RBAC (`true`), enabling ARM template/VM/Disk Encryption deployment access (`enabledForDeployment`, `enabledForTemplateDeployment`, `enabledForDiskEncryption`), opening `publicNetworkAccess` / `networkAcls.defaultAction: Allow`, or configuring `accessPolicies[]` inline.

### Security Context

Flipping `enableRbacAuthorization` or weakening `publicNetworkAccess` / `networkAcls.defaultAction` on an existing Key Vault is a subtle privilege-escalation (`T1098.003`) and cloud-firewall impairment (`T1686.001`) pivot. Because Azure RBAC `Owner` or `Key Vault Contributor` can edit vault properties without holding data-plane secret-read permissions, an attacker can flip a RBAC-protected vault back to Access Policies (`enableRbacAuthorization: false`) and inject their own `accessPolicies[]` entry—or flip an Access Policy vault to RBAC (`true`) where they already inherit a subscription-level `Key Vault Administrator` role—and open `networkAcls.defaultAction: Allow` while bypassing alerts tuned solely to `accessPolicies/write` or `VaultPatch`. Note that once `enablePurgeProtection: true` is enabled on a vault, it cannot be disabled via `vaults/write`.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.KeyVault/vaults/write`. Because `AzureActivity` typically omits the full vault JSON body, correlate with **Azure Resource Graph `ResourceChanges`** or `az keyvault show` to see which exact property (`enableRbacAuthorization`, `networkAcls`, `accessPolicies`) changed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Key Vault create or update (`Microsoft.KeyVault/vaults/write`, covering both full `PUT` updates [`VaultPut`] and partial `PATCH` updates [`VaultPatch`]). |
| `caller` | Principal modifying vault settings; verify against approved IaC service principals. |
| `resourceId` | Full ARM path identifying the targeted Key Vault and resource group. |
| `claims.ipaddr` | Source IP issuing the write; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK` for updates vs. `Created` for new vaults). |
| `correlationId` | Correlates permission-model or firewall changes with immediate `SecretList` / `SecretGet` / `KeyDecrypt` data-plane access. |

### What to Investigate

1. Query Azure Resource Graph `ResourceChanges` (or inspect `az keyvault show`) for changes to `enableRbacAuthorization`, `publicNetworkAccess`, `networkAcls`, `accessPolicies`, and `enabledForTemplateDeployment`.
2. Compare against companion [VaultPatch](/events/azure-vaultpatch/) and [Key Vault access-policy writes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/).
3. Pivot immediately into Key Vault `AuditEvent` logs for follow-on [SecretList](/events/azure-microsoft-keyvault-vaults-secrets-list/), [SecretGet](/events/azure-microsoft-keyvault-vaults-secrets-read/), [KeyDecrypt](/events/azure-microsoft-keyvault-vaults-keys-decrypt/), or [SecretPurge](/events/azure-microsoft-keyvault-vaults-secrets-purge/) activity.
4. Restore hardened RBAC authorization, Private Link / firewall restrictions, and `enablePurgeProtection: true`.

### Sample Event

**Synthetic scenario.** Draco updates existing Key Vault `kv-bowtruckle-prod` (`subStatus: OK`) via Azure CLI, changing vault access and networking configuration. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.KeyVault/vaults/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod"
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
    "uti": "kvWrt002ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000011",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000012",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:20:11.3182940Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000013",
  "operationName": {
    "value": "Microsoft.KeyVault/vaults/write",
    "localizedValue": "Create or Update Key Vault"
  },
  "resourceGroupName": "rg-bowtruckle-vault",
  "resourceProviderName": {
    "value": "Microsoft.KeyVault",
    "localizedValue": "Microsoft.KeyVault"
  },
  "resourceType": {
    "value": "Microsoft.KeyVault/vaults",
    "localizedValue": "Microsoft.KeyVault/vaults"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:20:11.9841022Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod",
    "message": "Microsoft.KeyVault/vaults/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Key Vault REST API: Vaults - Create Or Update](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/create-or-update)
- [Provide access to Key Vault keys, certificates, and secrets with Azure RBAC](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
