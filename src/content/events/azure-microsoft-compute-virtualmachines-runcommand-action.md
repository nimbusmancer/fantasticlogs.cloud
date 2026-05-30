---
title: Microsoft.Compute/virtualMachines/runCommand/action
description: Executes a script or command on an Azure VM without requiring network-based access
  such as SSH or RDP.
tactics:
  - execution
  - lateral-movement
techniques:
  - T1651
  - T1059
  - T1021
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Executes a script or command on an Azure VM without requiring network-based access such as SSH or RDP.

### Security Context

- Remote command execution services provide adversaries with direct OS-level access to managed instances, often without requiring SSH or RDP.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

Azure Activity Log

### Sample Event

Adversarial. Compromised user `draco@fantasticlogs.cloud` invokes the built-in `RunShellScript` (Linux) RunCommand against `vm-occamy-ingest-001`, executing a script that adds his SSH public key to `/root/.ssh/authorized_keys`. RunCommand bypasses the need for SSH/RDP network access — it runs through the Azure agent, which has VM-level root. Maps to T1651, T1059, T1021.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/virtualMachines/runCommand/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001"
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
  "correlationId": "90000000-0000-4000-8000-000010110000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010110001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:24:18.5172938Z",
  "id": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/events/90000000-0000-4000-8000-000010110001/ticks/638798272485172938",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010110010",
  "operationName": {
    "value": "Microsoft.Compute/virtualMachines/runCommand/action",
    "localizedValue": "Run Command on Virtual Machine"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/virtualMachines",
    "localizedValue": "Microsoft.Compute/virtualMachines"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T22:24:19.0148229Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "requestbody": "{\"commandId\":\"RunShellScript\",\"script\":[\"mkdir -p /root/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDRACOEXAMPLEpubkeyfingerprintXXXXXXXXXXXXXXXXXXX draco@evilcorp.example' >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys\"]}",
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001",
    "message": "Microsoft.Compute/virtualMachines/runCommand/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010110011",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "url": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/runCommand?api-version=2024-03-01"
  },
  "identity": null
}
```
