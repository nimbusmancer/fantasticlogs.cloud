---
title: PasswordRecoveryRequested
description: "Records initiation of an AWS root-user password recovery request."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact PasswordRecoveryRequested field serialization requires lab capture."
---

### Event

AWS documents `PasswordRecoveryRequested` as a sign-in event emitted when someone initiates the **"Forgot your password?"** flow for the AWS account **root user** (standard IAM users cannot trigger this web recovery flow). Triggering a recovery email does not prove access to the root email inbox, a completed password reset (`PasswordRecoveryCompleted`), MFA bypass, or a successful root sign-in. AWS Organizations centralized root-access management can remove root credentials on member accounts and prevent recovery.

### Security Context

An unexpected root password-recovery request can signal an attempted root account takeover or credential manipulation (contextual T1098) — for example, by an adversary who has compromised the root email inbox — though mistaken or authorized account recovery also generates it. Valid Accounts (T1078.004) is not mapped here because this event does not establish authenticated sign-in, and a `userIdentity.type: Root` label in the record is **not** evidence that the requester authenticated as root.

### Log Source

AWS CloudTrail management event with `eventSource: signin.amazonaws.com`, `eventName: PasswordRecoveryRequested`, and `eventType: AwsConsoleSignIn`, typically recorded in `us-east-1`. Ensure `us-east-1` management events are collected across all accounts. AWS confirms the event name in its root-password recovery guidance; exact `userIdentity`, `responseElements`, and `additionalEventData` serialization require captured-log validation.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Recorded as `Root` for the targeted account; does **not** prove the caller authenticated as root. |
| `responseElements.PasswordRecoveryRequested` | Status of the recovery-email initiation (`Success`), not completion of a password reset. |
| `sourceIPAddress`, `userAgent` | Client IP and browser context of the unauthenticated requester; compare with expected account owners. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID` | Timeline, recording Region (`us-east-1`), targeted account, and correlation ID. |
| `errorMessage` | Inspect rejected or rate-limited recovery attempts (`AwsConsoleSignIn` events omit standard API `errorCode` and surface failures via `errorMessage` and `responseElements`). |

### What to Investigate

1. Confirm the request with the root-account owner through an out-of-band channel and inspect the root email inbox for password-reset notifications or signs of inbox compromise.
2. Search `us-east-1` CloudTrail immediately after `eventTime` for [PasswordRecoveryCompleted](/events/aws-passwordrecoverycompleted/) and IAM MFA changes, and search **`us-east-1`, `us-east-2`, and `us-west-2`** for successful or failed root [ConsoleLogin](/events/aws-consolelogin/) events (root user `ConsoleLogin` events are recorded across those three AWS Regions, not exclusively `us-east-1`).
3. Verify whether root MFA is enforced and whether AWS Organizations centralized root-access management should be enabled for member accounts.
4. Pivot on `sourceIPAddress` across all accounts for probing or credential-stuffing activity; do not treat the IP alone as actor attribution.

### Sample Event

**Synthetic scenario.** An unauthenticated browser request initiates root password recovery for account `555123456789`. The `Root` identity block identifies the targeted account, not an authenticated root session. Exact `PasswordRecoveryRequested` field presence, `eventVersion`, and `additionalEventData` structure remain unverified against a captured AWS event.

```json
{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "Root",
    "principalId": "555123456789",
    "arn": "arn:aws:iam::555123456789:root",
    "accountId": "555123456789"
  },
  "eventTime": "2026-04-15T23:11:08Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "PasswordRecoveryRequested",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
  "requestParameters": null,
  "responseElements": {
    "PasswordRecoveryRequested": "Success"
  },
  "additionalEventData": {
    "MobileVersion": "No",
    "MFAUsed": "No"
  },
  "eventID": "90000000-0000-4000-8000-000101011100",
  "readOnly": false,
  "eventType": "AwsConsoleSignIn",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "signin.aws.amazon.com"
  }
}
```

### Sources

- [Reset a lost or forgotten AWS account root user password](https://repost.aws/knowledge-center/reset-root-user-password-aws-account)
- [AWS Management Console sign-in events in CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
