---
title: Microsoft Graph Activity Logs - Directory Reconnaissance
description: "Records HTTP GET reconnaissance requests against sensitive Microsoft Graph directory, role, application, and policy endpoints."
tactics:
  - discovery
techniques:
  - T1087.004
  - T1069.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Microsoft Graph"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn MicrosoftGraphActivityLogs table reference & overview docs; MITRE ATT&CK v19.1). Sample is synthetic; MicrosoftGraphActivityLogs exact column formatting and SignInActivityId linkage await lab capture."
---

### Event

Records an HTTP API request executed against Microsoft Graph (`https://graph.microsoft.com`), including read-only `GET` queries against users, groups, directory roles, Conditional Access policies, service principals, and applications. Unlike Entra ID `AuditLogs`—which only log state-changing directory writes—`MicrosoftGraphActivityLogs` captures read/list reconnaissance requests that would otherwise leave zero audit trail.

### Security Context

Post-compromise tools such as AzureHound, ROADrecon, GraphRunner, and custom PowerShell/Python scripts rapidly enumerate Entra ID accounts (`T1087.004`), privileged role assignments, and groups (`T1069.003`) over Microsoft Graph (`GET /v1.0/users`, `/groups`, `/applications`, `/servicePrincipals`, `/directoryRoles`, `/roleManagement/directory/roleAssignments`, `/identity/conditionalAccess/policies`). Because Entra ID's default read permissions allow standard member accounts to enumerate most directory objects, spikes of paginated `GET` requests from non-browser user agents (`python-requests`, `Go-http-client`, `AzureHound`, `PowerShell`) or unusual public clients (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`, `14d82eec-204b-4c2f-b7e8-296a70dab67e`) are high-signal cloud discovery indicators. IAM governance tools, HR sync connectors, and Entra Portal sessions also generate legitimate Graph `GET` bursts.

### Log Source

Microsoft Entra ID `MicrosoftGraphActivityLogs` diagnostic category, exported via Entra Diagnostic Settings to Azure Monitor Log Analytics (`MicrosoftGraphActivityLogs` table), Storage, or Event Hubs. Requires Entra ID P1 or P2 licensing and explicit opt-in via Diagnostic Settings; collection is not enabled by default and is not retroactive. **Log Analytics schema note:** `MicrosoftGraphActivityLogs` has **no** `Category` or `OperationName` columns (lowercase `category` / `operationName` appear only in raw Diagnostic Settings Event Hub/Storage JSON envelopes); in Log Analytics, `TenantId` is the Log Analytics Workspace ID while `AadTenantId` is the Entra directory tenant ID, and the table discriminator column is `Type: "MicrosoftGraphActivityLogs"`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `Type` / `AadTenantId` / `OperationId` | Identifies `MicrosoftGraphActivityLogs` rows in Log Analytics (where `Category` and `OperationName` do not exist), the Entra tenant GUID (`AadTenantId`, distinct from workspace `TenantId`), and the Graph operation identifier. |
| `RequestMethod` | HTTP verb (`GET` for read/list reconnaissance; `POST`/`PATCH`/`DELETE` for mutations or `$batch` enumeration). |
| `RequestUri` | Exact Microsoft Graph endpoint and query parameters (watch `/roleManagement/directory/roleAssignments`, `/users`, `/applications`, `/servicePrincipals`, `/policies`, and `/$batch`). |
| `UserId` | Entra object ID of the authenticated user for delegated requests (empty for app-only calls; pair with `ServicePrincipalId` and `AppId`). |
| `AppId` | Client application executing the Graph query (for example, `14d82eec-204b-4c2f-b7e8-296a70dab67e` for Microsoft Graph Command Line Tools or `04b07795-8ddb-461a-bbee-02f9e1bf7b46` for Azure CLI). |
| `IPAddress` | Client source IP sending the Graph HTTP call; correlate with `UserAgent`. |
| `SignInActivityId` | Joins the Graph API request directly to the originating `SigninLogs`, `AADNonInteractiveUserSignInLogs`, or `AADServicePrincipalSignInLogs` record strictly on `UniqueTokenIdentifier` (`uti` string, not `SigninLogs.Id`). |
| `ResponseStatusCode` | HTTP status (`200` succeeded vs. `403` permission denied); pair with `ResponseSizeBytes` to spot bulk exports. |

### What to Investigate

1. Aggregate `MicrosoftGraphActivityLogs` by `UserId`, `ServicePrincipalId`, `IPAddress`, and `UserAgent` over a 15-minute window to detect multi-endpoint sweeps across `/users`, `/groups`, `/applications`, `/servicePrincipals`, and `/roleManagement/directory/roleAssignments`.
2. Inspect `AppId`, `Scopes`, and `Roles` to verify whether a known reconnaissance client (Graph PowerShell, Azure CLI, or an unknown third-party app) performed the sweep, and inspect `POST /v1.0/$batch` requests used to condense enumeration.
3. Join `SignInActivityId` and `IPAddress` to [interactive sign-ins](/events/azure-entra-signinlogs-interactive/), [non-interactive sign-ins](/events/azure-entra-signinlogs-noninteractive/), or [service principal sign-ins](/events/azure-entra-signinlogs-serviceprincipal/) to establish how the token was obtained.
4. Check for follow-on privilege escalation or persistence immediately after directory discovery, such as [application credential additions](/events/azure-update-application-certificates-and-secrets/), [PIM activations](/events/azure-pim-role-activation-completed/), or [role assignments](/events/azure-add-member-to-role/).

### Sample Event

**Synthetic scenario.** The sample records a `GET` request to `/v1.0/roleManagement/directory/roleAssignments` via Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`) from an external IP address returning `200 OK` with `48192` bytes of directory role assignment data.

Exact field presence, `Scopes`/`Roles` delimiter syntax, and Log Analytics workspace export fields remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T17:48:11.9024112Z",
  "Type": "MicrosoftGraphActivityLogs",
  "TenantId": "70000000-0000-4000-8000-000000000001",
  "AadTenantId": "10000000-0000-4000-8000-000000000001",
  "OperationId": "90000000-0000-4000-8000-000200000111",
  "RequestId": "90000000-0000-4000-8000-000200000111",
  "ClientRequestId": "90000000-0000-4000-8000-000200000112",
  "ApiVersion": "v1.0",
  "RequestMethod": "GET",
  "RequestUri": "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?$top=999",
  "ResponseStatusCode": 200,
  "ResponseSizeBytes": 48192,
  "DurationMs": 146,
  "AppId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
  "ServicePrincipalId": "",
  "UserId": "30000000-0000-4000-8000-001010011010",
  "IPAddress": "203.0.113.66",
  "UserAgent": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
  "SignInActivityId": "siInt001ExampleUtiToken01",
  "TokenIssuedAt": "2026-04-15T17:42:11.6184290Z",
  "Scopes": "Directory.Read.All User.Read",
  "Roles": ""
}
```

### Sources

- [Microsoft Entra: Microsoft Graph activity logs overview](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-microsoft-graph-activity-logs)
- [Azure Monitor Logs table reference: MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)
- [MITRE ATT&CK T1087.004](https://attack.mitre.org/techniques/T1087/004/)
- [MITRE ATT&CK T1069.003](https://attack.mitre.org/techniques/T1069/003/)
