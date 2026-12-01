---
title: Microsoft.ContainerInstance/containerGroups/write
description: "Deploys or updates an Azure Container Instances (ACI) container group running serverless containers directly on Azure compute."
tactics:
  - execution
  - defense-impairment
  - impact
  - privilege-escalation
techniques:
  - T1610
  - T1578.002
  - T1496.001
  - T1548.005
csp: Azure
service: Azure - Container Instances
tags: ["Azure", "Container Instances", "Containers"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for containerGroups/write awaits lab capture."
---

### Event

Creates or updates an Azure Container Instances (ACI) container group (`Microsoft.ContainerInstance/containerGroups`), launching one or more Linux or Windows containers directly on managed Azure compute without provisioning a VM or AKS cluster. Container groups can pull arbitrary public Docker Hub images, expose public IP addresses, mount Azure File shares, attach user-assigned Managed Identities, and join private virtual networks.

### Security Context

ACI is a frequent target for stealthy serverless container deployment (`T1610`), evading VM-based EDR/Defender for Servers agents (`T1578.002`), large-scale cloud cryptojacking (`T1496.001`), and Managed Identity privilege escalation (`T1548.005`). Attackers with `Contributor` access can spin up dozens of high-CPU/GPU container groups running miners across unused Azure regions, or deploy a single lightweight container inside a private VNet with an attached user-assigned Managed Identity to pivot internally and harvest IMDS tokens with minimal VM-level visibility. Batch jobs, ephemeral CI/CD agents, and serverless microservices also deploy ACI container groups legitimately.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.ContainerInstance/containerGroups/write`. Because the Activity Log omits the container image, entrypoint command, CPU/GPU allocation, and environment variables, inspect the live container group via ARM (`az container show`) or Azure Resource Graph—and check Azure Monitor diagnostic tables (`ContainerInstanceLog`, `ContainerEvent`, or `AzureDiagnostics`; legacy workspaces may use `ContainerInstanceLog_CL` / `ContainerEvent_CL`) if diagnostic logging is configured.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ACI container group deployment (`Microsoft.ContainerInstance/containerGroups/write`). |
| `caller` | Principal launching the container group; compare against expected CI/CD or batch-job service principals. |
| `resourceId` | Full ARM path naming the resource group and container group name. |
| `claims.ipaddr` | Source IP issuing the deployment; pair with `claims.appid` and sign-in records. |
| `status.value` | Outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` / `OK`). |
| `correlationId` | Correlates container creation with parallel multi-region loops, policy deletions, or Managed Identity assignments. |

### What to Investigate

1. Inspect the deployed container group specification (`az container show`) for untrusted public registry images, suspicious `command` overrides, high vCPU/GPU allocations, public IP exposure, or private VNet subnet placement.
2. Aggregate `Microsoft.ContainerInstance/containerGroups/write` counts across subscriptions and regions to detect rapid cryptomining bursts, and check for preceding [Azure Policy assignment deletions](/events/azure-microsoft-authorization-policyassignments-delete/) or [exemptions](/events/azure-microsoft-authorization-policyexemptions-write/).
3. Verify whether an existing privileged user-assigned identity was attached via [Managed Identity assignment](/events/azure-microsoft-managedidentity-userassignedidentities-assign-action/) and inspect [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/) for token abuse.
4. Check for companion `Microsoft.ContainerInstance/containerGroups/containers/exec/action` events indicating interactive shell access into a running container.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy deploying an ACI container group (`aci-worker-gpu-01`) inside `rg-draco-staging-666` via Azure CLI.

Exact field presence, `subStatus` values (`Created` vs. `Accepted`), and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.ContainerInstance/containerGroups/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.ContainerInstance/containerGroups/aci-worker-gpu-01"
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
    "uti": "aciGrp020ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000191",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000192",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:51:08.4021933Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000193",
  "operationName": {
    "value": "Microsoft.ContainerInstance/containerGroups/write",
    "localizedValue": "Create or Update Container Group"
  },
  "resourceGroupName": "rg-draco-staging-666",
  "resourceProviderName": {
    "value": "Microsoft.ContainerInstance",
    "localizedValue": "Microsoft.ContainerInstance"
  },
  "resourceType": {
    "value": "Microsoft.ContainerInstance/containerGroups",
    "localizedValue": "Microsoft.ContainerInstance/containerGroups"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.ContainerInstance/containerGroups/aci-worker-gpu-01",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T18:51:09.1820411Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.ContainerInstance/containerGroups/aci-worker-gpu-01",
    "message": "Microsoft.ContainerInstance/containerGroups/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Container Instances REST API: Container Groups - Create Or Update](https://learn.microsoft.com/en-us/rest/api/container-instances/container-groups/create-or-update)
- [Azure Container Instances: Monitoring and logging](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-log-analytics)
- [MITRE ATT&CK T1610](https://attack.mitre.org/techniques/T1610/)
- [MITRE ATT&CK T1578.002](https://attack.mitre.org/techniques/T1578/002/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
