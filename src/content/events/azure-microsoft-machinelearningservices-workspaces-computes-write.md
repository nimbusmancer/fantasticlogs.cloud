---
title: Microsoft.MachineLearningServices/workspaces/computes/write
description: "Provisions or updates an Azure Machine Learning compute instance or GPU compute cluster capable of running notebooks and arbitrary code under a Managed Identity."
tactics:
  - defense-impairment
  - impact
  - privilege-escalation
techniques:
  - T1578.002
  - T1496.001
  - T1548.005
csp: Azure
service: Azure - Machine Learning
tags: ["Azure", "Azure ML", "AI Security", "Cryptojacking"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for MachineLearningServices computes/write awaits lab capture."
---

### Event

Creates or updates an Azure Machine Learning compute instance (`ComputeInstance`, hosting JupyterLab/SSH) or scalable GPU/CPU compute cluster (`AmlCompute`) inside an Azure ML workspace (`Microsoft.MachineLearningServices/workspaces/computes/write`). ML compute instances can attach a system-assigned or user-assigned Managed Identity, mount workspace datastores (Azure Blob/ADLS/Key Vault), run custom setup scripts on boot, and provision high-end NVIDIA GPU SKUs (`Standard_NC*`, `Standard_ND*`).

### Security Context

Azure ML compute provisioning is a multi-threat cloud AI signal covering rogue cloud compute creation (`T1578.002`), **GPU cryptojacking** (`T1496.001`), and **Managed Identity privilege escalation** (`T1548.005`)—Azure's direct counterpart to GCP Vertex AI `NotebookService.CreateInstance`. Because Azure ML workspaces commonly reside in subscriptions with elevated GPU vCPU quotas and broad access to training datasets, Key Vaults, and Container Registries, an attacker can launch GPU clusters for cryptomining or create a compute instance attached to a privileged user-assigned Managed Identity (or steal credentials from workspace datastores via `listSecrets/action`). Data scientists regularly spin up ML compute instances, so alert on unfamiliar callers, sudden GPU cluster scale-ups across regions, `enableNodePublicIp: true`, or SSH access enabled on sensitive workspaces.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.MachineLearningServices/workspaces/computes/write` (also monitor `workspaces/datastores/listSecrets/action` and `workspaces/computes/listKeys/action`). Inspect the compute SKU, attached Managed Identity, and setup scripts via `az ml compute show`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Provisions or modifies Azure ML compute instances/clusters (`Microsoft.MachineLearningServices/workspaces/computes/write`). |
| `caller` | Principal launching ML compute; verify against authorized data-science or MLOps principals. |
| `resourceId` | Full ARM path naming the targeted Azure ML workspace and new compute instance/cluster name. |
| `claims.ipaddr` | Source IP issuing the provisioning request; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed` / `Accepted`) paired with `subStatus.value`. |
| `correlationId` | Correlates compute creation with Managed Identity assignment, datastore secret listings, or Azure OpenAI key access. |

### What to Investigate

1. Inspect the created compute resource (`az ml compute show`) for high-cost GPU VM SKUs (`Standard_NC*`/`ND*`), `enableNodePublicIp: true`, SSH enabled, custom boot `setupScripts`, and attached `identity.userAssignedIdentities`.
2. Check for companion ML credential/data access: `Microsoft.MachineLearningServices/workspaces/datastores/listSecrets/action`, [Azure OpenAI listKeys](/events/azure-microsoft-cognitiveservices-accounts-listkeys-action/), and [user-assigned identity assignment](/events/azure-microsoft-managedidentity-userassignedidentities-assign-action/).
3. Pivot into [Managed Identity sign-in logs](/events/azure-entra-signinlogs-managedidentity/) and Key Vault `AuditEvent` logs for the compute's attached identity immediately after provisioning.
4. Terminate unauthorized compute clusters and enforce Azure Policy restricting allowed VM/GPU SKUs and public IP assignment.

### Sample Event

**Synthetic scenario.** Draco provisions an Azure ML compute cluster (`gpu-cluster-nc96`) inside workspace `mlw-occamy-prod` via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.MachineLearningServices/workspaces/computes/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-ai/providers/Microsoft.MachineLearningServices/workspaces/mlw-occamy-prod/computes/gpu-cluster-nc96"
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
    "uti": "amlCmp015ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000141",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000142",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T20:01:28.5019283Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000143",
  "operationName": {
    "value": "Microsoft.MachineLearningServices/workspaces/computes/write",
    "localizedValue": "Create or Update Compute"
  },
  "resourceGroupName": "rg-occamy-ai",
  "resourceProviderName": {
    "value": "Microsoft.MachineLearningServices",
    "localizedValue": "Microsoft.MachineLearningServices"
  },
  "resourceType": {
    "value": "Microsoft.MachineLearningServices/workspaces/computes",
    "localizedValue": "Microsoft.MachineLearningServices/workspaces/computes"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-ai/providers/Microsoft.MachineLearningServices/workspaces/mlw-occamy-prod/computes/gpu-cluster-nc96",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T20:01:29.2104822Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-ai/providers/Microsoft.MachineLearningServices/workspaces/mlw-occamy-prod/computes/gpu-cluster-nc96",
    "message": "Microsoft.MachineLearningServices/workspaces/computes/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Machine Learning REST API: Compute - Create Or Update](https://learn.microsoft.com/en-us/rest/api/azureml/compute/create-or-update)
- [Azure Machine Learning: Enterprise security and governance](https://learn.microsoft.com/en-us/azure/machine-learning/concept-enterprise-security)
- [MITRE ATT&CK T1578.002](https://attack.mitre.org/techniques/T1578/002/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
