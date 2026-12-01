---
title: Microsoft.Network/azureFirewalls/write
description: "Modifies an Azure Firewall resource, its linked Firewall Policy reference, or classic Standard rule collections—weakening hub perimeter inspection."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: Azure
service: Azure - Network
tags: ["Azure", "Network", "Azure Firewall", "Firewall"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; Activity Log request-body omission for azureFirewalls/write and firewallPolicies/ruleCollectionGroups/write awaits lab capture."
---

### Event

Creates or updates an Azure Firewall resource (`Microsoft.Network/azureFirewalls/write`), including swapping its attached `firewallPolicy` reference, updating IP configurations/SKU properties, or modifying classic Standard rule collections and classic `threatIntelMode` (`Deny` -> `Alert` or `Off`). **Important Premium / Firewall Policy distinction:** Azure Firewall Premium mandates management through a Firewall Policy—so Premium IDPS (`intrusionDetection.mode`), TLS inspection, and policy-managed rule collections log under `Microsoft.Network/firewallPolicies/write` and `Microsoft.Network/firewallPolicies/ruleCollectionGroups/write`, not `azureFirewalls/write`.

### Security Context

Swapping a firewall's linked `firewallPolicy` reference to a weaker policy, weakening classic Standard rule collections, or disabling `threatIntelMode` directly impairs hub cloud firewall controls (`T1686.001`), exposing private spoke workloads to inbound C2 or enabling unobstructed outbound exfiltration. Monitor `Microsoft.Network/firewallPolicies/write` and `Microsoft.Network/firewallPolicies/ruleCollectionGroups/write` alongside `azureFirewalls/write` to cover Firewall Policy and Premium IDPS downgrades. Network-security CI/CD pipelines update firewall resources during change windows, so alert on interactive CLI/Portal modifications, policy swaps, `threatIntelMode: Off`, IDPS downgrades, or wildcard `*` allow rules.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Network/azureFirewalls/write` (always pair with `Microsoft.Network/firewallPolicies/write` and `Microsoft.Network/firewallPolicies/ruleCollectionGroups/write` for Firewall Policy-managed and Premium SKU firewalls). Use **Azure Resource Graph `ResourceChanges`** or `az network firewall show` to inspect exact property and policy-link diffs omitted from `AzureActivity`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Modifies Azure Firewall posture or rule collections (`Microsoft.Network/azureFirewalls/write`). |
| `caller` | Principal modifying hub firewall security; verify against approved network-security pipelines. |
| `resourceId` | Full ARM path naming the targeted hub Azure Firewall and resource group. |
| `claims.ipaddr` | Source IP issuing the change; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK` for updates vs. `Created`). |
| `correlationId` | Correlates firewall modifications with companion UDR bypasses, NSG rule writes, or Bastion/SQL exposure. |

### What to Investigate

1. Diff the firewall configuration and linked Firewall Policy via Azure Resource Graph `ResourceChanges` (checking `threatIntelMode`, `intrusionDetection.mode`, DNAT rules, and newly added `Allow` network/application rules).
2. Check for companion `Microsoft.Network/firewallPolicies/ruleCollectionGroups/write`, [UDR route writes](/events/azure-microsoft-network-routetables-routes-write/), [NSG rule writes](/events/azure-microsoft-network-networksecuritygroups-securityrules-write/), and [diagnostic settings tampering](/events/azure-microsoft-insights-diagnosticsettings-write/).
3. Pivot into `AZFWNetworkRule`, `AZFWApplicationRule`, `AZFWNatRule`, and `AZFWIdpsSignature` diagnostic logs right after `eventTimestamp` for newly allowed connections.
4. Revert unauthorized firewall edits via IaC and enforce change-approved GitOps for hub firewall policies.

### Sample Event

**Synthetic scenario.** Draco updates hub firewall `afw-hub-prod` inside `rg-network-hub` (`subStatus: OK`) via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.Network/azureFirewalls/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-network-hub/providers/Microsoft.Network/azureFirewalls/afw-hub-prod"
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
    "uti": "afwWrt019ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000181",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000182",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T20:16:44.1190422Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000183",
  "operationName": {
    "value": "Microsoft.Network/azureFirewalls/write",
    "localizedValue": "Create or Update Azure Firewall"
  },
  "resourceGroupName": "rg-network-hub",
  "resourceProviderName": {
    "value": "Microsoft.Network",
    "localizedValue": "Microsoft.Network"
  },
  "resourceType": {
    "value": "Microsoft.Network/azureFirewalls",
    "localizedValue": "Microsoft.Network/azureFirewalls"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-network-hub/providers/Microsoft.Network/azureFirewalls/afw-hub-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T20:16:44.9012833Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-network-hub/providers/Microsoft.Network/azureFirewalls/afw-hub-prod",
    "message": "Microsoft.Network/azureFirewalls/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Firewall REST API: Azure Firewalls - Create Or Update](https://learn.microsoft.com/en-us/rest/api/firewall/azure-firewalls/create-or-update)
- [Azure Firewall monitoring and structured logs](https://learn.microsoft.com/en-us/azure/firewall/firewall-structured-logs)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
