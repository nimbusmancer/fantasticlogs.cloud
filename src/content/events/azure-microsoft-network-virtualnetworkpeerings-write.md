---
title: Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write
description: "Creates or updates one side of an Azure virtual network peering."
tactics:
  - defense-impairment
techniques:
  - T1599
csp: Azure
service: Azure - Network
tags: ["Azure", "Network"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; Activity Log requestbody inclusion and claims serialization await lab capture."
---

### Event

Writes a VNet peering configuration (`Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write`), which can link VNets within the same subscription, across subscriptions, or across separate Microsoft Entra tenants. Both sides must reach `Connected` for peering to be established, and address spaces must not overlap. Peering is not inherently transitive; NSGs, routes, forwarded-traffic settings, and gateways still control usable paths.

### Security Context

Unauthorized peering can bridge an intended network boundary (`T1599`, 3-cloud VPC peering parity with AWS `CreateVpcPeeringConnection` and GCP `compute.networks.addPeering`). Particularly high-risk are **cross-tenant or external-subscription peerings**, where an adversary links an isolated private production VNet directly to an attacker-controlled VNet—potentially enabling private-network reachability, centralized firewall bypass, or covert private-backbone egress when NSGs and routes permit. An approved topology change is also common, and one successful write alone does not prove completed bidirectional peering (`Connected`) or actual traffic transfer.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write`. Correlate `status`, `subStatus`, and final resource state; accepted asynchronous requests may still fail. Request bodies and HTTP details are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM VNet peering write (`Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write`). |
| `caller` | Principal creating or updating the peering link; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Local VNet and peering resource path. |
| `properties.requestbody` | Submitted `remoteVirtualNetwork.id`, `allowVirtualNetworkAccess`, `allowForwardedTraffic`, and gateway transit flags when exported. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` vs. `OK`). |
| `correlationId` | Correlates local peering setup with reciprocal remote-VNet peering writes or NSG edits. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved network change ticket.
2. Verify whether `remoteVirtualNetwork.id` belongs to an authorized subscription and the same Entra tenant (treat unknown external subscriptions or cross-tenant VNets as urgent peering-hijack indicators), and recover both peering configurations/states.
3. Review `allowVirtualNetworkAccess`, `allowForwardedTraffic`, gateway settings, address spaces, effective routes, and companion [NSG rule writes](/events/azure-microsoft-network-networksecuritygroups-securityrules-write/) or [flow-log deletions](/events/azure-microsoft-network-networkwatchers-flowlogs-delete/).
4. Correlate actual traffic and workload authentication before claiming access to the remote network.

### Sample Event

**Synthetic scenario.** The sample requests a production-to-security peering with forwarded traffic allowed and gateway options disabled. It does not show the reverse peering or a Connected state.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Network/virtualNetworks/vnet-prod-eastus/virtualNetworkPeerings/prod-to-security-peering"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "puid": "1003200000000666",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "http://schemas.microsoft.com/identity/claims/wids": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "uti": "vnetPeer209ExampleUti",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100011000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100011001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:38:11.3211087Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100011010",
  "operationName": {
    "value": "Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write",
    "localizedValue": "Create or Update Virtual Network Peering"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Network",
    "localizedValue": "Microsoft.Network"
  },
  "resourceType": {
    "value": "Microsoft.Network/virtualNetworks/virtualNetworkPeerings",
    "localizedValue": "Microsoft.Network/virtualNetworks/virtualNetworkPeerings"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Network/virtualNetworks/vnet-prod-eastus/virtualNetworkPeerings/prod-to-security-peering",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T18:38:11.8902154Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Network/virtualNetworks/vnet-prod-eastus/virtualNetworkPeerings/prod-to-security-peering",
    "message": "Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"properties\":{\"allowVirtualNetworkAccess\":true,\"allowForwardedTraffic\":true,\"allowGatewayTransit\":false,\"useRemoteGateways\":false,\"remoteVirtualNetwork\":{\"id\":\"/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-security/providers/Microsoft.Network/virtualNetworks/vnet-security-eastus\"}}}"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Virtual Network: Create, change, or delete a virtual network peering](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-manage-peering)
- [Azure virtual network peering overview](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1599](https://attack.mitre.org/techniques/T1599/)
