---
title: Entra ID Service Principal Sign-In (AADServicePrincipalSignInLogs)
description: "Records an authentication event for a Microsoft Entra ID service principal using a client secret, X.509 certificate, or federated identity credential."
tactics:
  - initial-access
  - stealth
  - lateral-movement
techniques:
  - T1078.004
  - T1550.001
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Sign-In Logs", "Workload Identity"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn AADServicePrincipalSignInLogs & AuditLogs table schemas; MITRE ATT&CK v19.1). Sample is synthetic; Diagnostic Settings ServicePrincipalSignInLogs JSON nesting and credential-key field names await lab capture."
---

### Event

Records an app-only (daemon / client credentials flow) authentication performed by an Entra ID service principal to acquire an access token for Microsoft Graph, Azure Resource Manager, Key Vault, or another protected API. Unlike user sign-ins, service principals authenticate non-interactively with a client secret, X.509 certificate assertion, or OIDC federated identity credential and bypass user-focused MFA controls unless Workload Identity Conditional Access is licensed and enforced.

### Security Context

Service principal sign-in logs expose unauthorized use of stolen static client secrets or X.509 certificates (`T1078.004`) as well as abused federated OIDC tokens or OAuth client assertions (`T1550.001`). Attackers routinely add a backdoor secret or certificate to a high-privilege app registration or service principal, or harvest secrets from CI/CD pipelines, source repos, and Key Vaults, then authenticate from external infrastructure. Because service principals frequently run automated jobs, baseline normal source IPs, target resources (`resourceId`), and expected `servicePrincipalCredentialKeyId` values.

### Log Source

Microsoft Entra ID Service Principal Sign-in Logs (`category: ServicePrincipalSignInLogs`), exported via Entra Diagnostic Settings (requires Entra ID P1/P2 licensing) to Log Analytics (`AADServicePrincipalSignInLogs` table), Storage, or Event Hubs. Diagnostic Settings streams are not enabled by default for Log Analytics and must be explicitly selected in Entra ID Diagnostic Settings. **Log Analytics schema note:** JSON `properties.resourceId` flattens to the `ResourceIdentity` column in `AADServicePrincipalSignInLogs` (distinct from top-level `ResourceId`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `category` | Identifies workload service principal sign-ins (`ServicePrincipalSignInLogs`) routed to `AADServicePrincipalSignInLogs`. |
| `properties.servicePrincipalId` | Object ID of the authenticating service principal; pair with `properties.servicePrincipalName` and `properties.appId`. |
| `properties.servicePrincipalCredentialKeyId` | Key GUID of the specific client secret or certificate used; match directly against `KeyIdentifier` in recent credential-addition audit logs. |
| `properties.servicePrincipalCredentialThumbprint` | SHA-1 certificate thumbprint when authenticating via X.509 certificate (empty for client secrets). |
| `properties.resourceId` | Target API audience receiving the token (`ResourceIdentity` column in Log Analytics `AADServicePrincipalSignInLogs`, e.g., `00000003-0000-0000-c000-000000000000` for Microsoft Graph or `797f4846-ba00-4fd7-ba43-dac1f8f63013` for ARM). |
| `properties.ipAddress` | Source IP authenticating as the workload; alert on IPs outside expected CI/CD runners, Azure egress ranges, or corporate NATs. |
| `properties.uniqueTokenIdentifier` | Links the issued app-only token to downstream ARM Activity Logs and Microsoft Graph API calls. |

### What to Investigate

1. Match `properties.servicePrincipalCredentialKeyId` against recent [service principal credential updates](/events/azure-microsoft-directory-serviceprincipals-credentials-update/), [application certificate/secret additions](/events/azure-update-application-certificates-and-secrets/), or [federated identity credential additions](/events/azure-add-federated-identity-credential/) to spot newly planted backdoor credentials.
2. Review `properties.ipAddress`, `properties.location`, and `properties.autonomousSystemNumber` against the workload's normal runtime environment (for example, an on-prem backup app suddenly authenticating from a foreign VPS).
3. Inspect the service principal's effective [app role assignments](/events/azure-add-app-role-assignment-to-service-principal/) and Azure RBAC roles (`Microsoft.Authorization/roleAssignments`) to bound blast radius.
4. Correlate `properties.uniqueTokenIdentifier` against ARM `AzureActivity` (`Claims_d.uti`) and `MicrosoftGraphActivityLogs` (`SignInActivityId`), and pivot on `properties.servicePrincipalId` (or `properties.appId`), `correlationId`, and timestamp windows in Entra `AuditLogs` (`InitiatedBy.app.servicePrincipalId`, since `AuditLogs` does not include a `UniqueTokenIdentifier` column) for API actions executed immediately after token issuance.

### Sample Event

**Synthetic scenario.** The sample records a successful service principal authentication by `Phoenix-Backup` from an external IP address targeting Microsoft Graph using the `KeyIdentifier` (`60000000-0000-4000-8000-000011001101`) created in a prior credential addition.

Exact field presence, federated-credential attribution fields, and Diagnostic Settings versus Log Analytics schema serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T19:19:08.1149022Z",
  "resourceId": "/tenants/10000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam",
  "operationName": "Sign-in activity",
  "operationVersion": "1.0",
  "category": "ServicePrincipalSignInLogs",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "resultType": "0",
  "resultSignature": "None",
  "durationMs": 0,
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000200000021",
  "Level": 4,
  "location": "US",
  "properties": {
    "id": "90000000-0000-4000-8000-000200000022",
    "createdDateTime": "2026-04-15T19:19:08.1149022Z",
    "appId": "40000000-0000-4000-8000-000000000012",
    "servicePrincipalId": "40000000-0000-4000-8000-000000000010",
    "servicePrincipalName": "Phoenix-Backup",
    "servicePrincipalCredentialKeyId": "60000000-0000-4000-8000-000011001101",
    "servicePrincipalCredentialThumbprint": "",
    "ipAddress": "203.0.113.66",
    "correlationId": "90000000-0000-4000-8000-000200000021",
    "conditionalAccessStatus": "notApplied",
    "resourceDisplayName": "Microsoft Graph",
    "resourceId": "00000003-0000-0000-c000-000000000000",
    "tokenIssuerType": "AzureAD",
    "autonomousSystemNumber": 64512,
    "uniqueTokenIdentifier": "siSp003ExampleUtiToken01",
    "status": {
      "errorCode": 0,
      "failureReason": "Other."
    },
    "location": {
      "city": "Ashburn",
      "state": "Virginia",
      "countryOrRegion": "US"
    }
  }
}
```

### Sources

- [Microsoft Entra sign-in logs: Service principal sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins#service-principal-sign-ins)
- [Azure Monitor Logs table reference: AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs)
- [Microsoft Entra Workload ID Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity)
- [Microsoft Entra ID Protection: Workload identity risk](https://learn.microsoft.com/en-us/entra/id-protection/concept-workload-identity-risk)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
