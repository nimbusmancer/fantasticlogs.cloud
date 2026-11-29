---
title: Microsoft.Network/routeTables/routes/write
description: "Creates or updates a User-Defined Route (UDR) in an Azure route table, enabling hub Azure Firewall inspection bypass or traffic redirection."
tactics:
  - defense-impairment
techniques:
  - T1599
  - T1686.001
csp: Azure
service: Azure - Network
tags: ["Azure", "Network", "UDR", "Routing"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log request-body omission for routeTables/routes/write awaits lab capture."
---

### Event

Adds or modifies a User-Defined Route (UDR) inside an Azure Route Table (`Microsoft.Network/routeTables/routes/write`), specifying an `addressPrefix` (such as `0.0.0.0/0` or a specific external C2/exfil CIDR) and a `nextHopType` (`Internet`, `VirtualAppliance`, `VnetLocal`, `VirtualNetworkGateway`, or `None`). In hub-and-spoke Azure architectures where spoke subnets force `0.0.0.0/0` through a hub Azure Firewall or NVA (`VirtualAppliance`), adding a more-specific route or changing `0.0.0.0/0` to `nextHopType: Internet` immediately bypasses centralized firewall inspection.

### Security Context

Tampering with Azure UDRs bypasses network security boundaries and centralized egress filtering (`T1599`, `T1686.001`), giving full 3-cloud network-routing parity alongside AWS `CreateRoute` and GCP `compute.routes.insert`. Attackers who gain `Network Contributor` on a spoke resource group can carve out a `/32` or `/24` `nextHopType: Internet` route pointing straight to their exfiltration server—bypassing the hub Azure Firewall without touching any Firewall policy rules in the hub subscription! Because production route tables are tightly managed via landing-zone IaC, interactive UDR changes are high-signal network-evasion alerts.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Network/routeTables/routes/write` (also monitor `routeTables/routes/delete` and `routeTables/write`). Because `AzureActivity` does not inline `addressPrefix` or `nextHopType`, inspect the live route via `az network route-table route show` or Azure Resource Graph `ResourceChanges`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Creates or overwrites an Azure User-Defined Route (`Microsoft.Network/routeTables/routes/write`). |
| `caller` | Principal modifying subnet routing; distinguish hub-and-spoke IaC pipelines from interactive users. |
| `resourceId` | Identifies the modified route table and specific UDR route name. |
| `claims.ipaddr` | Source IP submitting the route change; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` / `OK`). |
| `correlationId` | Correlates UDR tampering with companion NSG edits, VNet peerings, or Azure Firewall policy updates. |

### What to Investigate

1. Retrieve the modified route (`az network route-table route show`) and inspect `addressPrefix`, `nextHopType` (alert immediately on `Internet` overriding a `VirtualAppliance` default route, or an unfamiliar NVA `nextHopIpAddress`).
2. Check for companion network defense impairment: [Azure Firewall writes](/events/azure-microsoft-network-azurefirewalls-write/), [VNet peering writes](/events/azure-microsoft-network-virtualnetworkpeerings-write/), [NSG security rule writes](/events/azure-microsoft-network-networksecuritygroups-securityrules-write/), or [NSG Flow Log deletions](/events/azure-microsoft-network-networkwatchers-flowlogs-delete/).
3. Review VNet/NSG Flow Logs for outbound connections from subnets attached to the route table toward the newly routed `addressPrefix`.
4. Revert unauthorized UDRs via IaC and enforce Azure Policy preventing `nextHopType: Internet` overrides on spoke subnets.

### Sample Event

**Synthetic scenario.** Draco adds a custom UDR (`bypass-exfil-cidr`) to spoke route table `rt-occamy-spoke-prod` via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.Network/routeTables/routes/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Network/routeTables/rt-occamy-spoke-prod/routes/bypass-exfil-cidr"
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
    "uti": "udrWrt018ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000171",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000172",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T20:13:04.8829140Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000173",
  "operationName": {
    "value": "Microsoft.Network/routeTables/routes/write",
    "localizedValue": "Create or Update Route"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Network",
    "localizedValue": "Microsoft.Network"
  },
  "resourceType": {
    "value": "Microsoft.Network/routeTables/routes",
    "localizedValue": "Microsoft.Network/routeTables/routes"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Network/routeTables/rt-occamy-spoke-prod/routes/bypass-exfil-cidr",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T20:13:05.5129041Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Network/routeTables/rt-occamy-spoke-prod/routes/bypass-exfil-cidr",
    "message": "Microsoft.Network/routeTables/routes/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Virtual Network REST API: Routes - Create Or Update](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/routes/create-or-update)
- [Azure virtual network traffic routing (User-defined routes)](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview)
- [MITRE ATT&CK T1599](https://attack.mitre.org/techniques/T1599/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
