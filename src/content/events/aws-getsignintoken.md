---
title: GetSigninToken
description: "Requests a federation sign-in token to convert temporary AWS credentials into a Management Console session."
tactics:
  - initial-access
  - stealth
techniques:
  - T1078.004
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

The AWS federation endpoint (`signin.aws.amazon.com/federation`) exchanges supported temporary AWS credentials (such as `AssumedRole` or `GetFederationToken` credentials) for a sign-in token used to construct a console login URL. Requesting the token (`GetSigninToken`) and completing `ConsoleLogin` are separate steps. The resulting sign-in URL is valid for 15 minutes (distinct from the underlying credential or console session lifetime), and the exchange grants no new permissions.

### Security Context

Legitimate custom identity brokers use this endpoint to federate users into the AWS Management Console. Adversaries who hold stolen temporary API credentials (for example, from an EC2 instance role or Lambda execution role) also call `GetSigninToken` to pivot from CLI/API access into an interactive browser console session (contextual T1078.004). Token issuance alone is neither credential theft (T1528) nor stolen-token replay (T1550.001) without evidence of unauthorized credential abuse.

### Log Source

AWS CloudTrail management event with `eventSource: signin.amazonaws.com`, `eventName: GetSigninToken`, and `eventType: AwsConsoleSignIn`. Sign-in events typically log in `us-east-1` (or the regional signin endpoint called) and scrub `requestParameters` to avoid exposing temporary credentials. Because `AwsConsoleSignIn` is a non-API sign-in event, CloudTrail omits `requestID` (carrying `eventID` instead) and surfaces failures via `errorMessage` and `responseElements` rather than a standard API `errorCode`. Verify collection across `us-east-1` and relevant regional trails.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.sessionContext` | Temporary `AssumedRole` or `FederatedUser` session requesting the console sign-in token. |
| `responseElements.GetSigninToken`, `responseElements.credentials.accessKeyId` | Token issuance status (`Success`) and associated temporary `ASIA` key (or newly issued session key if custom `SessionDuration` was requested). |
| `additionalEventData.MFAUsed` | Sign-in endpoint MFA indicator; does not reliably reflect upstream external IdP MFA enforcement. |
| `sourceIPAddress`, `userAgent` | Client origin and tool fingerprint (custom scripts/brokers vs. expected federation infrastructure). |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID` | Timeline, sign-in Region, account, and correlation identifier (`AwsConsoleSignIn` events omit API `requestID`). |
| `errorMessage` | Distinguish failed federation exchanges from issued sign-in tokens (sign-in events report failures via `errorMessage` and `responseElements` rather than a standard API `errorCode`). |

### What to Investigate

1. Confirm the recorded outcome and compare the temporary role/federated identity, source IP, and `userAgent` with approved identity-broker infrastructure.
2. Trace the originating STS call ([AssumeRole](/events/aws-assumerole/), [GetFederationToken](/events/aws-getfederationtoken/), or EC2/Lambda workload role issuance) by `userIdentity.accessKeyId`. Workload roles that never use the AWS Console invoking `GetSigninToken` are high-signal anomalies.
3. Correlate subsequent [ConsoleLogin](/events/aws-consolelogin/) events and console API actions within the 15-minute sign-in token window.
4. Review upstream authentication evidence separately: `additionalEventData.MFAUsed` does not reliably indicate whether an external identity provider required MFA.

### Sample Event

**Synthetic scenario.** An assumed role session (`ConsoleFederation/draco-console`) requests a federation sign-in token from `us-east-1.signin.aws.amazon.com`. The record shows successful token issuance and the associated `ASIA` key ID, not the sign-in token value itself or a completed browser login. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAEXAMPLE0000000001:draco-console",
    "arn": "arn:aws:sts::555123456789:assumed-role/ConsoleFederation/draco-console",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRACOFEDSESS0666",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAEXAMPLE0000000001",
        "arn": "arn:aws:iam::555123456789:role/ConsoleFederation",
        "accountId": "555123456789",
        "userName": "ConsoleFederation"
      },
      "webIdFederationData": {},
      "attributes": {
        "creationDate": "2026-04-15T21:21:38Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T21:24:05Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "GetSigninToken",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "Java/1.8.0_382",
  "requestParameters": null,
  "responseElements": {
    "GetSigninToken": "Success",
    "credentials": {
      "accessKeyId": "ASIADRACOFEDSESS0666"
    }
  },
  "additionalEventData": {
    "MobileVersion": "No",
    "MFAUsed": "No"
  },
  "eventID": "90000000-0000-4000-8000-000101001001",
  "readOnly": false,
  "eventType": "AwsConsoleSignIn",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "us-east-1.signin.aws.amazon.com"
  }
}
```

### Sources

- [Enabling custom identity broker access to the AWS console](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-custom-url.html)
- [AWS Management Console sign-in events in CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
