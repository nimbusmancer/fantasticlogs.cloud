---
title: Entra ID Interactive User Sign-In (SigninLogs)
description: "Records an interactive Microsoft Entra ID user sign-in event, including authentication protocol, MFA claims, and Conditional Access evaluation."
tactics:
  - initial-access
  - stealth
  - credential-access
techniques:
  - T1078.004
  - T1528
  - T1110
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Sign-In Logs"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Entra Diagnostic Settings SignInLogs JSON nesting and Conditional Access detail serialization await lab capture."
---

### Event

Records an interactive sign-in where a human user directly supplies credentials, completes an authentication challenge, or authorizes a delegated sign-in flow (such as OAuth 2.0 device code flow or interactive browser login) against Microsoft Entra ID. The record captures the initiating client application, target resource, authentication protocol, Conditional Access outcome, risk signals, and resulting status code (`0` for success).

### Security Context

Interactive sign-in logs are the primary telemetry source for detecting initial compromise with valid cloud credentials (`T1078.004`), password spraying and credential stuffing bursts (`T1110`, visible via elevated `errorCode` `50126`/`50053` failures across accounts), and adversary-in-the-middle (AiTM) or OAuth device code phishing used to harvest access and refresh tokens (`T1528`). High-signal anomalies include `authenticationProtocol: "deviceCode"` from unexpected client apps (such as Azure CLI or Microsoft Authentication Broker), logins from unfamiliar ASNs or anonymizers, impossible travel, and successful sign-ins where Conditional Access evaluated `notApplied` or `failure` bypassed expected MFA requirements. Normal remote work, VPN switches, and browser-based CLI authentication also generate interactive sign-ins.

### Log Source

Microsoft Entra ID Sign-in Logs (`category: SignInLogs`), exported via Entra Diagnostic Settings to Azure Monitor Log Analytics (`SigninLogs` table), Storage, or Event Hubs. **Licensing nuance:** Entra ID Free retains sign-in logs in the portal for 7 days and does **not** support Diagnostic Settings export; Entra ID P1/P2 provides 30-day portal retention and Diagnostic Settings export, while Entra ID P2 (ID Protection) is required to populate `riskLevelDuringSignIn`, `riskLevelAggregated`, and `riskState`. Diagnostic Settings exports nest sign-in attributes under `properties`, whereas the Log Analytics `SigninLogs` table flattens top-level columns (`UserPrincipalName`, `AuthenticationProtocol`, `ConditionalAccessStatus`, `ResultType`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `category` | Identifies interactive user sign-ins (`SignInLogs`) versus non-interactive, service principal, or managed identity streams. |
| `properties.userPrincipalName` | Authenticating user identity; pair with `properties.userId` to track across UPN changes. |
| `properties.authenticationProtocol` | Captures high-risk sign-in flows such as `deviceCode`, `ropc`, or `none` (standard browser interactive flow). |
| `properties.appId` | Client application requesting the token (for example, `04b07795-8ddb-461a-bbee-02f9e1bf7b46` for Microsoft Azure CLI); pair with `properties.resourceId`. |
| `properties.ipAddress` | Source IP observed by Entra ID; correlate with `properties.location` and `properties.autonomousSystemNumber`. |
| `properties.conditionalAccessStatus` | Effective Conditional Access evaluation (`success`, `failure`, `notApplied`) alongside `properties.appliedConditionalAccessPolicies`. |
| `properties.status.errorCode` | Numeric Entra sign-in outcome (`0` = success; non-zero codes such as `50074`, `50126`, or `53003` detail MFA prompts, bad credentials, or CA blocks). |
| `correlationId` | Correlates the sign-in with subsequent directory edits, token refreshes, or MFA registration events. |

### What to Investigate

1. Confirm `properties.status.errorCode` (`0` for success) and review `properties.authenticationProtocol`—treat unexpected `deviceCode` or `ropc` logins for privileged accounts or CLI public clients as high priority.
2. Inspect `properties.conditionalAccessStatus`, `properties.authenticationRequirement`, and `properties.appliedConditionalAccessPolicies` to verify whether MFA and device compliance were enforced or bypassed via recent [Conditional Access policy updates](/events/azure-update-conditional-access-policy/) or [policy deletions](/events/azure-delete-conditional-access-policy/).
3. Pivot on `properties.sessionId` and `properties.userId` into [non-interactive user sign-ins](/events/azure-entra-signinlogs-noninteractive/) to identify follow-on token replay across ARM, Microsoft Graph, or Office 365 APIs.
4. Check for immediate post-login persistence such as [authentication method registrations](/events/azure-update-user-authentication-methods/), [OAuth application consents](/events/azure-consent-to-application/), or role changes.

### Sample Event

**Synthetic scenario.** The sample shows a successful interactive sign-in using the `deviceCode` authentication protocol to obtain a Microsoft Graph token via the Azure CLI public client application from an external IP address.

Exact field presence, nested `appliedConditionalAccessPolicies` structure, and Diagnostic Settings versus Graph `signIn` casing remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:42:11.6184290Z",
  "resourceId": "/tenants/10000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam",
  "operationName": "Sign-in activity",
  "operationVersion": "1.0",
  "category": "SignInLogs",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "resultType": "0",
  "resultSignature": "None",
  "durationMs": 0,
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000200000001",
  "Level": 4,
  "location": "US",
  "properties": {
    "id": "90000000-0000-4000-8000-000200000002",
    "createdDateTime": "2026-04-15T17:42:11.6184290Z",
    "userDisplayName": "Draco Malfoy",
    "userPrincipalName": "draco@fantasticlogs.cloud",
    "userId": "30000000-0000-4000-8000-001010011010",
    "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "appDisplayName": "Microsoft Azure CLI",
    "ipAddress": "203.0.113.66",
    "clientAppUsed": "Mobile Apps and Desktop clients",
    "userAgent": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "correlationId": "90000000-0000-4000-8000-000200000001",
    "conditionalAccessStatus": "success",
    "isInteractive": true,
    "riskDetail": "none",
    "riskLevelAggregated": "medium",
    "riskLevelDuringSignIn": "medium",
    "riskState": "atRisk",
    "resourceDisplayName": "Microsoft Graph",
    "resourceId": "00000003-0000-0000-c000-000000000000",
    "authenticationRequirement": "multiFactorAuthentication",
    "authenticationProtocol": "deviceCode",
    "incomingTokenType": "none",
    "tokenIssuerType": "AzureAD",
    "autonomousSystemNumber": 64512,
    "sessionId": "90000000-0000-4000-8000-000200000003",
    "uniqueTokenIdentifier": "siInt001ExampleUtiToken01",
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
    },
    "appliedConditionalAccessPolicies": [
      {
        "id": "60000000-0000-4000-8000-000011101100",
        "displayName": "CA001 - Require MFA for all admins",
        "enforcedGrantControls": [
          "Mfa"
        ],
        "result": "success"
      }
    ]
  }
}
```

### Sources

- [Microsoft Entra sign-in logs overview](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [Azure Monitor Logs table reference: SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft Graph: signIn resource type](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
- [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)
