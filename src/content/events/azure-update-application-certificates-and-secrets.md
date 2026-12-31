---
title: Update Application - Certificates And Secrets Management
description: "Adds, updates, or removes client secrets or X.509 certificates on a Microsoft Entra ID Application registration object."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Application Registration"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Entra audit activities reference; MITRE ATT&CK v19.1). Sample is synthetic; preserves production U+2013 en-dash activityDisplayName and bracketed KeyDescription tuple serialization."
---

### Event

Adds, rotates, or removes a client secret (`KeyType=Password`) or X.509 certificate (`KeyType=AsymmetricX509Cert`) directly on a Microsoft Entra ID `Application` registration object. This is distinct from `Add service principal credentials`, which modifies the tenant-local `ServicePrincipal` object; credentials added to an `Application` object authorize authentication for its backing service principal (and across tenants for multi-tenant registrations).

### Security Context

Adding a rogue client secret or X.509 certificate to an existing high-privilege Application registration is one of the most common Entra ID persistence and privilege-escalation techniques (`T1098.001`). Application owners, Cloud Application Administrators, Application Administrators, and Global Administrators can attach an additional credential without disrupting existing workload secrets—inheriting all Microsoft Graph application permissions (`RoleManagement.ReadWrite.Directory`, `Mail.Read`, `Application.ReadWrite.All`) and Azure RBAC roles held by the app's service principal. Scheduled certificate and secret rotations generate the same audit event; focus on unexpected actors, new credentials added alongside existing valid ones, or credentials added to privileged/multi-tenant apps.

### Log Source

Microsoft Entra directory audit logs (`category: ApplicationManagement`, `loggedByService: Core Directory`), with `activityDisplayName: Update application – Certificates and secrets management` and `operationType: Update`. **Character-encoding detection warning:** production Entra ID emits a Unicode **en-dash** (`–`, `U+2013`), **not** an ASCII hyphen-minus (`-`, `U+002D`)—an exact match on `"Update application - Certificates and secrets management"` silently misses 100% of production events. Write SIEM/KQL rules using substring or character-safe matching (for example, `OperationName has "Certificates and secrets management"` or matching both `U+2013` and `-`). Monitor alongside `Add application`, `Update application` (used for Federated Identity Credentials), and `Add service principal credentials` in `AuditLogs`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Pinpoints secret or certificate changes on an `Application` object (`Update application – Certificates and secrets management` with `U+2013` en-dash; match safely with `has "Certificates and secrets management"`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying app credentials (or `initiatedBy.app.servicePrincipalId`); verify ownership or Application Administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP of the actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Targeted `Application` object ID (distinct from the `ServicePrincipal` object ID and `appId`). |
| `targetResources[].modifiedProperties` | Captures `KeyDescription` (`KeyIdentifier`, `KeyType=AsymmetricX509Cert` vs. `Password`, `KeyUsage`, `DisplayName`); secret material is never logged. |
| `correlationId` | Correlates credential insertion with preceding owner grants or immediate service principal sign-ins using the new `KeyIdentifier`. |

### What to Investigate

1. Diff `oldValue` versus `newValue` in `KeyDescription` inside `targetResources[].modifiedProperties` to extract the newly added `KeyIdentifier`, `KeyType` (`Password` vs. `AsymmetricX509Cert`), and `DisplayName`.
2. Check whether the actor was recently granted ownership via [Add owner to application](/events/azure-add-owner-to-application/) or whether credentials were also added directly to the [service principal](/events/azure-microsoft-directory-serviceprincipals-credentials-update/) or via [federated identity credentials](/events/azure-add-federated-identity-credential/).
3. Inventory all Microsoft Graph [app role assignments](/events/azure-add-app-role-assignment-to-service-principal/) and Azure RBAC roles granted to the application's backing service principal.
4. Pivot on the new `KeyIdentifier` inside [service principal sign-in logs](/events/azure-entra-signinlogs-serviceprincipal/) (`properties.servicePrincipalCredentialKeyId`) to detect immediate token acquisition from unauthorized infrastructure.

### Sample Event

**Synthetic scenario.** The sample adds a new X.509 certificate credential (`KeyIdentifier=60000000-0000-4000-8000-000022002201`) to the `Phoenix-Backup` Application registration while retaining its existing password credential.

Exact field presence, `KeyDescription` formatting across Portal versus Graph `addKey`/`addPassword` calls, and `Included Updated Properties` values remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000091_3B5F7_77412908",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-000200000091",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update application – Certificates and secrets management",
  "activityDateTime": "2026-04-15T19:16:05.8812034Z",
  "loggedByService": "Core Directory",
  "operationType": "Update",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "30000000-0000-4000-8000-001010011010",
      "displayName": "Draco Malfoy",
      "userPrincipalName": "draco@fantasticlogs.cloud",
      "ipAddress": "203.0.113.66"
    }
  },
  "targetResources": [
    {
      "id": "40000000-0000-4000-8000-000000000011",
      "displayName": "Phoenix-Backup",
      "type": "Application",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "KeyDescription",
          "oldValue": "[\"[KeyIdentifier=60000000-0000-4000-8000-000011001100,KeyType=Password,KeyUsage=Verify,DisplayName=ProdSecret2026]\"]",
          "newValue": "[\"[KeyIdentifier=60000000-0000-4000-8000-000011001100,KeyType=Password,KeyUsage=Verify,DisplayName=ProdSecret2026]\",\"[KeyIdentifier=60000000-0000-4000-8000-000022002201,KeyType=AsymmetricX509Cert,KeyUsage=Verify,DisplayName=SyncCert]\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"KeyDescription\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)"
    }
  ]
}
```

### Sources

- [Microsoft Graph: application addKey](https://learn.microsoft.com/en-us/graph/api/application-addkey?view=graph-rest-1.0)
- [Microsoft Graph: application addPassword](https://learn.microsoft.com/en-us/graph/api/application-addpassword?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
