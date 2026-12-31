---
title: Microsoft.ContainerService/managedClusters/runCommand/action
description: "Requests execution of a command through AKS Run Command."
tactics:
  - execution
techniques:
  - T1609
  - T1059.013
csp: Azure
service: Azure - AKS
tags: ["Azure", "AKS"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log & AKS Run Command docs; MITRE ATT&CK v19.1). Sample is synthetic; ARM Activity Log omits POST runCommand/action request bodies."
---

### Event

AKS Run Command uses a transient command pod to run tools such as `kubectl` and `helm` through Azure management APIs. It requires `runcommand/action` permission and `commandResults/read` to retrieve results. It avoids a direct client connection to a private API endpoint, but pod scheduling, cluster configuration, authentication context, and network requirements still matter.

### Security Context

Unauthorized AKS Run Command invocations support Container Administration Command (`T1609`, cross-cloud parity with AWS ECS `ExecuteCommand` and GCP GKE `pods.exec.create`) and Container CLI/API execution (`T1059.013`, modeling `kubectl`/`helm` commands run via the control plane). This operation alone does not prove lateral movement or execution inside an existing workload container. Accepted requests can fail later, and command output is limited to 512 kB.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.ContainerService/managedClusters/runCommand/action`. Inspect `status`/`subStatus` and related records; asynchronous acceptance (`202 Accepted`) is not final resource-state evidence. **Important logging caveats:** real `AzureActivity` **omits `properties.requestbody` for `POST .../runCommand/action`**, so the submitted `kubectl`/`helm` command text is not visible in the Activity Log. In addition, AKS Kubernetes audit logs (`kube-audit` / `kube-audit-admin`) are **disabled by default** and must be enabled via Diagnostic Settings on the AKS cluster—use full `kube-audit` (`AKSAudit`) rather than `kube-audit-admin` (`AKSAuditAdmin`) if you need to see read-only commands such as `kubectl get secrets` or WebSocket `pods/exec` (`Verb: "get"`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM AKS Run Command action (`Microsoft.ContainerService/managedClusters/runCommand/action`). |
| `caller` | Principal invoking container-cluster command execution; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the targeted AKS cluster and resource group. |
| `claims.ipaddr` | Client source IP submitting the AKS Run Command request; correlate with Entra sign-ins. |
| `status.value` | Outcome paired with `subStatus.value` (`Accepted` HTTP 202 vs. final result). |
| `correlationId` | Joins the `Started`, `Accepted`, `Succeeded`, or `Failed` lifecycle records of this single `runCommand/action` operation. Companion kubeconfig downloads have separate correlation IDs and must be correlated via `caller`, `resourceId`, `claims.ipaddr`, and timestamp; `commandResults/read` is an ARM `GET` call and is not recorded in `AzureActivity`. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify approved command content, management permissions, and companion [admin](/events/azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action/) or [user kubeconfig listings](/events/azure-microsoft-containerservice-managedclusters-listclusterusercredential-action/).
3. Note that `commandResults/read` is an ARM `GET` call and is not emitted to `AzureActivity` (and `commandId` is omitted when response bodies are not logged). Pivot to AKS Kubernetes audit logs (`AKSAudit` / `AKSAuditAdmin`) to inspect the transient `command-<id>` pod created in the `aks-command` namespace—and, if the `commandId` is recovered while retained, query `az aks command result --command-id <id>`.
4. Because `AzureActivity` omits the submitted `kubectl`/`helm` command body, pivot into AKS `kube-audit` logs (including [AKS pods/exec](/events/azure-aks-kube-audit-pods-exec/) and [ClusterRoleBinding creation](/events/azure-aks-kube-audit-clusterrolebindings-create/)) to determine what API calls actually ran inside the cluster.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` invokes AKS Run Command (`POST .../runCommand`) against `aks-occamy-prod`. HTTP 202 indicates acceptance, not command completion. Consistent with real ARM Activity Log behavior, the submitted `command` request body is omitted—Kubernetes audit logs (`kube-audit`) are required to see what `kubectl`/`helm` actions ran inside the cluster.

Exact field presence, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.ContainerService/managedClusters/runCommand/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerService/managedClusters/aks-occamy-prod"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "aud": "https://management.core.windows.net/",
    "iss": "https://sts.windows.net/10000000-0000-4000-8000-000000000001/",
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud"
  },
  "correlationId": "90000000-0000-4000-8000-000011000100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000011000101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:58:42.7382194Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000011000110",
  "operationName": {
    "value": "Microsoft.ContainerService/managedClusters/runCommand/action",
    "localizedValue": "Run a command against an AKS Managed Cluster"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.ContainerService",
    "localizedValue": "Microsoft.ContainerService"
  },
  "resourceType": {
    "value": "Microsoft.ContainerService/managedClusters",
    "localizedValue": "Microsoft.ContainerService/managedClusters"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerService/managedClusters/aks-occamy-prod",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T22:58:43.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerService/managedClusters/aks-occamy-prod",
    "message": "Microsoft.ContainerService/managedClusters/runCommand/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000011000111",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerService/managedClusters/aks-occamy-prod/runCommand?api-version=2024-02-01"
  },
  "identity": null
}
```

### Sources

- [Azure Kubernetes Service: Access a private AKS cluster using Run Command](https://learn.microsoft.com/en-us/azure/aks/access-private-cluster)
- [Azure REST API: Managed Clusters - Run Command](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/run-command?view=rest-aks-2026-02-01)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1609](https://attack.mitre.org/techniques/T1609/)
- [MITRE ATT&CK T1059.013](https://attack.mitre.org/techniques/T1059/013/)
