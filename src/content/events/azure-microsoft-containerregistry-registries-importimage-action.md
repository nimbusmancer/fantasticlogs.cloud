---
title: Microsoft.ContainerRegistry/registries/importImage/action
description: "Imports a container image from an external public/private registry into an Azure Container Registry (ACR), enabling image backdooring and supply-chain persistence."
tactics:
  - persistence
techniques:
  - T1525
csp: Azure
service: Azure - Container Registry
tags: ["Azure", "Container Registry", "Containers", "Supply Chain"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; Activity Log async lifecycle serialization for importImage/action awaits lab capture."
---

### Event

Triggers an ARM management-plane `importImage` action (`Microsoft.ContainerRegistry/registries/importImage/action`) instructing Azure Container Registry (ACR) to pull a container image directly from an external registry (such as Docker Hub, GHCR, or an attacker-controlled registry) and overwrite or create a target tag (for example, `prod-api:latest`) inside the internal ACR—without even needing local Docker tooling or ACR data-plane push credentials. Direct Docker CLI pushes (`docker push`) are logged separately on the data plane inside `ContainerRegistryRepositoryEvents` (`OperationName: Push`) when ACR Diagnostic Settings are enabled.

### Security Context

Implanting a backdoored container image into an internal ACR (`T1525`, Azure parity with AWS ECR `PutImage` and GCP Artifact Registry image pushes) gives adversaries durable code execution across every AKS cluster, App Service, Azure Container App, and ACI container group pulling that image tag—especially when `mode: Force` overwrites an existing mutable tag such as `:latest` or `:stable`. Legitimate CI/CD pipelines and base-image mirroring jobs also use `importImage/action` and `docker push`, so alert on interactive user callers, unfamiliar external source registries, or forced overwrites of production tags.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.ContainerRegistry/registries/importImage/action`. Two key blind spots apply: (1) default `AzureActivity` records for `importImage/action` omit `requestbody` (hiding the external source registry/image URI, target tags, and `mode: Force`), and (2) `ContainerRegistryRepositoryEvents` (required both to inspect imported tags/digests and to see direct `docker push` / OCI uploads alongside `ContainerRegistryLoginEvents`) is **disabled by default** until ACR Diagnostic Settings are configured.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Management-plane image import (`Microsoft.ContainerRegistry/registries/importImage/action`). |
| `caller` | Principal importing the external image; distinguish approved image-mirroring pipelines from interactive users. |
| `resourceId` | Full ARM path naming the targeted internal Azure Container Registry. |
| `claims.ipaddr` | Source IP issuing the import call; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Asynchronous lifecycle outcome (`Accepted` for HTTP 202 does not confirm import completion; watch for the subsequent `Succeeded` or `Failed` record). |
| `correlationId` | Correlates image import with companion `ContainerRegistryRepositoryEvents` `Push`/`Pull` events and AKS/ACI rollouts. |

### What to Investigate

1. Query `ContainerRegistryRepositoryEvents` (`OperationName == "Push"`) on the target ACR around `eventTimestamp` to identify the exact repository, tag, image digest (`sha256:...`), and whether an existing production tag was overwritten.
2. Check for preceding [ACR admin credential listings](/events/azure-microsoft-containerregistry-registries-listcredentials-action/) or `Microsoft.ContainerRegistry/registries/tokens/write` (scoped token creation).
3. Inspect downstream container runtimes pulling from that ACR—[AKS pods/exec](/events/azure-aks-kube-audit-pods-exec/), [ACI container group deployments](/events/azure-microsoft-containerinstance-containergroups-write/), and App Service container restarts—and scan the imported digest with Microsoft Defender for Containers.
4. Enforce tag immutability / quarantine policies, disable ACR admin accounts, and require signed image verification (Notation / Cosign) before deployment.

### Sample Event

**Synthetic scenario.** Draco invokes `importImage/action` against production registry `acroccamyprod` via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.ContainerRegistry/registries/importImage/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamyprod"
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
    "uti": "acrImp007ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000061",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000062",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:37:19.4420193Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000063",
  "operationName": {
    "value": "Microsoft.ContainerRegistry/registries/importImage/action",
    "localizedValue": "Import Image"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.ContainerRegistry",
    "localizedValue": "Microsoft.ContainerRegistry"
  },
  "resourceType": {
    "value": "Microsoft.ContainerRegistry/registries",
    "localizedValue": "Microsoft.ContainerRegistry/registries"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamyprod",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T19:37:20.1190482Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamyprod/importImage",
    "message": "Microsoft.ContainerRegistry/registries/importImage/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Container Registry REST API: Registries - Import Image](https://learn.microsoft.com/en-us/rest/api/containerregistry/registries/import-image)
- [Logs for diagnostic evaluation and auditing in Azure Container Registry](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-diagnostic-audit-logs)
- [MITRE ATT&CK T1525](https://attack.mitre.org/techniques/T1525/)
