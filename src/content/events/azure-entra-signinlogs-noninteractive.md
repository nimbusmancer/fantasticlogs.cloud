---
title: Entra ID Non-Interactive User Sign-In (AADNonInteractiveUserSignInLogs)
description: "Records a non-interactive Microsoft Entra ID user sign-in performed via refresh tokens, Primary Refresh Tokens (PRTs), or silent client token renewal."
tactics:
  - initial-access
  - stealth
  - lateral-movement
techniques:
  - T1078.004
  - T1550.001
  - T1550.004
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Sign-In Logs"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Graph signIn & AADNonInteractiveUserSignInLogs schemas; MITRE ATT&CK v19.1). Sample is synthetic; Diagnostic Settings NonInteractiveUserSignInLogs JSON nesting awaits lab capture."
---

### Event

Records a sign-in performed silently on behalf of a user without presenting an interactive authentication prompt—typically when a desktop app, browser session, CLI tool, or mobile client exchanges an existing refresh token, Primary Refresh Token (PRT), or family-of-client-IDs (FOCI) token for a new access token against another cloud resource (such as Azure Resource Manager or Microsoft Graph).

### Security Context

Non-interactive sign-in logs are essential for detecting stolen session cookies (`T1550.004`), replayed refresh tokens and PRT theft (`T1550.001`), and quiet post-compromise cloud activity using valid credentials (`T1078.004`). When an attacker steals a session via AiTM phishing or extracts a PRT/refresh token from a compromised endpoint, the initial interactive login may belong to the legitimate victim while subsequent token redemptions from attacker infrastructure appear exclusively in `AADNonInteractiveUserSignInLogs`. Because modern clients constantly refresh tokens in the background, this stream has high volume; focus on IP/ASN shifts within the same `sessionId`, token exchanges to high-value resources (`797f4846-ba00-4fd7-ba43-dac1f8f63013` for ARM or `00000003-0000-0000-c000-000000000000` for Graph), and unexpected user-agents.

### Log Source

Microsoft Entra ID Non-interactive User Sign-in Logs (`category: NonInteractiveUserSignInLogs`), opt-in via Entra Diagnostic Settings (requires Entra ID P1/P2 licensing) to Log Analytics (`AADNonInteractiveUserSignInLogs` table), Storage, or Event Hubs. Plan Log Analytics ingestion budgets carefully—this table is routinely 10x–50x higher volume than `SigninLogs`. Diagnostic exports wrap attributes inside `properties`, whereas the Log Analytics table flattens fields and frequently stores nested arrays (such as `Status`, `DeviceDetail`, `LocationDetails`) as JSON strings requiring `parse_json()` in KQL.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `category` | Identifies silent user token exchanges (`NonInteractiveUserSignInLogs`) routed to `AADNonInteractiveUserSignInLogs`. |
| `properties.userPrincipalName` | User whose refresh token or PRT is being redeemed; cross-check `properties.userId`. |
| `properties.incomingTokenType` | Indicates how the silent login authenticated (for example, `primaryRefreshToken`, `refreshToken`, `saml11`, `saml20`, or `remoteDesktopToken`). |
| `properties.sessionId` | Ties silent token renewals back to the originating interactive sign-in; IP or OS drift on a single `sessionId` strongly suggests token replay. |
| `properties.ipAddress` | Client IP redeeming the token; compare against the IP recorded in the initial interactive login. |
| `properties.appId` | Client application presenting the token; pair with `properties.resourceId` to see lateral pivot across APIs (such as Graph to ARM). |
| `properties.uniqueTokenIdentifier` | Unique token identifier (`uti`) that links directly to `claims.uti` inside Azure Activity Logs and Microsoft Graph Activity Logs. |

### What to Investigate

1. Pivot on `properties.sessionId` back to [interactive user sign-ins](/events/azure-entra-signinlogs-interactive/) and compare `ipAddress`, `autonomousSystemNumber`, `deviceDetail`, and `userAgent` for mid-session hijacking.
2. Inspect `properties.resourceId` and `properties.appId` to spot Family of Client IDs (FOCI) pivots—for example, a token originally acquired via a benign Office app silently minting an Azure Resource Manager (`797f4846-ba00-4fd7-ba43-dac1f8f63013`) or Key Vault token.
3. Correlate `properties.uniqueTokenIdentifier` (`uti`) against ARM Activity Logs (such as [role assignment writes](/events/azure-microsoft-authorization-roleassignments-write/) or [storage key listing](/events/azure-microsoft-storage-storageaccounts-listkeys-action/)) to confirm actions performed under the replayed token.
4. If compromise is confirmed, revoke user refresh tokens (`revokeSignInSessions`), verify [Conditional Access policies](/events/azure-update-conditional-access-policy/), and audit newly added credentials or devices.

### Sample Event

**Synthetic scenario.** The sample records a non-interactive sign-in redeeming a `refreshToken` from the earlier unmanaged Linux Azure CLI `deviceCode` session (`sessionId: 90000000-0000-4000-8000-000200000003`) to mint a Windows Azure Service Management API (ARM) access token (stolen device-bound PRTs from managed Windows endpoints instead record `incomingTokenType: "primaryRefreshToken"` with a populated `deviceDetail.deviceId`).

Exact field presence, `incomingTokenType` enumerations, and Diagnostic Settings versus Log Analytics schema serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:46:28.3190441Z",
  "resourceId": "/tenants/10000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam",
  "operationName": "Sign-in activity",
  "operationVersion": "1.0",
  "category": "NonInteractiveUserSignInLogs",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "resultType": "0",
  "resultSignature": "None",
  "durationMs": 0,
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000200000011",
  "Level": 4,
  "location": "US",
  "properties": {
    "id": "90000000-0000-4000-8000-000200000012",
    "createdDateTime": "2026-04-15T17:46:28.3190441Z",
    "userDisplayName": "Draco Malfoy",
    "userPrincipalName": "draco@fantasticlogs.cloud",
    "userId": "30000000-0000-4000-8000-001010011010",
    "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "appDisplayName": "Microsoft Azure CLI",
    "ipAddress": "203.0.113.66",
    "clientAppUsed": "Mobile Apps and Desktop clients",
    "userAgent": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "correlationId": "90000000-0000-4000-8000-000200000011",
    "conditionalAccessStatus": "success",
    "isInteractive": false,
    "resourceDisplayName": "Windows Azure Service Management API",
    "resourceId": "797f4846-ba00-4fd7-ba43-dac1f8f63013",
    "authenticationRequirement": "singleFactorAuthentication",
    "incomingTokenType": "refreshToken",
    "tokenIssuerType": "AzureAD",
    "autonomousSystemNumber": 64512,
    "sessionId": "90000000-0000-4000-8000-000200000003",
    "uniqueTokenIdentifier": "siNonInt002ExampleUti01",
    "status": {
      "errorCode": 0,
      "failureReason": "Other."
    },
    "deviceDetail": {
      "deviceId": "",
      "displayName": "",
      "operatingSystem": "Linux",
      "browser": "Python",
      "isCompliant": false,
      "isManaged": false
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

- [Microsoft Entra sign-in logs: Non-interactive user sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins#non-interactive-user-sign-ins)
- [Azure Monitor Logs table reference: AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
- [MITRE ATT&CK T1550.004](https://attack.mitre.org/techniques/T1550/004/)
