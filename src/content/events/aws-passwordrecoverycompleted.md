---
title: PasswordRecoveryCompleted
description: "Records completion of an AWS account root-user password reset via the sign-in recovery flow."
tactics:
  - persistence
  - privilege-escalation
  - impact
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact PasswordRecoveryCompleted field serialization requires lab capture."
---

### Event

Emitted when a password reset initiated through the AWS root-user **"Forgot your password?"** flow is completed using the verification link sent to the account's root email address. Standard IAM users and federated principals cannot use this flow. Unlike `PasswordRecoveryRequested` (which anyone knowing the root email address can trigger), `PasswordRecoveryCompleted` confirms that the requester controlled the root email link and actually replaced the root password.

### Security Context

An unauthorized `PasswordRecoveryCompleted` event indicates likely compromise of the root account email inbox and active root-account takeover — simultaneously manipulating root credentials (T1098) and locking out the legitimate root owner (T1531). Completing password recovery does not by itself disable root MFA, so a subsequent root `ConsoleLogin` still requires any enrolled root MFA factor. Treat any unapproved occurrence as a critical account-takeover incident.

### Log Source

AWS CloudTrail management event with `eventSource: signin.amazonaws.com`, `eventName: PasswordRecoveryCompleted`, and `eventType: AwsConsoleSignIn`, logged in `us-east-1`. Ensure `us-east-1` management-event trails cover all accounts. Exact `userIdentity`, `responseElements`, and `additionalEventData` serialization require captured-log validation.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Identifies the affected account's `Root` identity (`accountId` / `arn`). |
| `responseElements.PasswordRecoveryCompleted` | Status (`Success`) confirming the root password was replaced. |
| `sourceIPAddress`, `userAgent` | Client IP and browser that clicked the reset link and set the new password; compare with the preceding `PasswordRecoveryRequested` IP. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID` | Timeline, recording Region (`us-east-1`), targeted account, and correlation ID. |
| `errorMessage` | Inspect failed or expired recovery completions (`AwsConsoleSignIn` events omit standard API `errorCode` and surface failures via `errorMessage` and `responseElements`). |

### What to Investigate

1. Immediately verify the password reset out of band with the account custodian and inspect the root email mailbox for compromise, forwarding rules, or deleted AWS reset messages.
2. Correlate the preceding [PasswordRecoveryRequested](/events/aws-passwordrecoveryrequested/) event and compare `sourceIPAddress` and `userAgent`.
3. Search `us-east-1` and all Regions after `eventTime` for root [ConsoleLogin](/events/aws-consolelogin/), [CreateAccessKey](/events/aws-createaccesskey/), [CreateUser](/events/aws-createuser/), [DeactivateMFADevice](/events/aws-deactivatemfadevice/), and [LeaveOrganization](/events/aws-leaveorganization/).
4. If unauthorized, rotate the root password, enforce hardware MFA, enable AWS Organizations centralized root-access management ([AssumeRoot](/events/aws-assumeroot/)), and open an urgent AWS Support case.

### Sample Event

**Synthetic scenario.** A browser session at `203.0.113.66` completes root password recovery for account `555123456789`. Exact `PasswordRecoveryCompleted` field presence, `eventVersion`, and `additionalEventData` structure remain unverified against a captured AWS event.

```json
{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "Root",
    "principalId": "555123456789",
    "arn": "arn:aws:iam::555123456789:root",
    "accountId": "555123456789"
  },
  "eventTime": "2026-04-15T23:14:29Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "PasswordRecoveryCompleted",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
  "requestParameters": null,
  "responseElements": {
    "PasswordRecoveryCompleted": "Success"
  },
  "additionalEventData": {
    "MobileVersion": "No",
    "MFAUsed": "No"
  },
  "eventID": "90000000-0000-4000-8000-000200000101",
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
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
