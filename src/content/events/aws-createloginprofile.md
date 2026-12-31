---
title: CreateLoginProfile
description: "Creates a console password for an IAM user."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; password field omission vs. masking awaits lab capture."
---

### Event

Creates a console password for an existing IAM user that does not yet have a login profile, or—when invoked via AWS Organizations Centralized Root Access Management (`sts:AssumeRoot` with the `IAMCreateRootUserPassword` task policy)—enables root user password recovery on a member account. Updating an existing password uses `UpdateLoginProfile`; this operation does not create the IAM user or API access keys. Both `UserName` and `Password` are optional in the API (`UserName` defaults to the calling principal, and both `UserName` and `Password` must be omitted in `AssumeRoot` root-password-recovery calls).

### Security Context

Adding an unauthorized console password to a programmatic-only IAM user—or enabling root password recovery on a member account via `sts:AssumeRoot` (`IAMCreateRootUserPassword`)—creates a persistent interactive access path (`T1098.001`). Approved user onboarding produces the same event. This operation does not grant new permissions, remove MFA devices, or modify access keys, and creating a password does not by itself prove a console sign-in succeeded.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateLoginProfile`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. CloudTrail omits or masks the submitted password, and `errorCode`/`errorMessage` must be inspected for `EntityAlreadyExists` or `PasswordPolicyViolation`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential/session context; distinguish the caller from the target user. |
| `requestParameters.userName` | Optional target IAM user receiving the console password (often distinct from `userIdentity.userName`; omitted when targeting the calling principal or during `AssumeRoot` root password recovery—do not require it to be non-null in SIEM rules). |
| `requestParameters.passwordResetRequired` | Whether a password reset is required at next sign-in (`false` does not bypass MFA). |
| `responseElements.loginProfile.userName`, `responseElements.loginProfile.createDate` | Confirmed target user and profile creation timestamp on success. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed changes. |

### What to Investigate

1. Confirm the request outcome, calling identity, target user, and approved onboarding ticket. Review failed attempts separately.
2. Check whether the target IAM user was intended to be programmatic-only (service/bot user) and whether `passwordResetRequired` was set to `false`.
3. Inspect the target user's MFA configuration and effective permissions separately.
4. Correlate subsequent [ConsoleLogin](/events/aws-consolelogin/) attempts and any [UpdateLoginProfile](/events/aws-updateloginprofile/), [DeactivateMFADevice](/events/aws-deactivatemfadevice/), or [AssumeRoot](/events/aws-assumeroot/) activity (check `userIdentity.type: Root` and `userIdentity.sessionContext.assumedRoot: "true"` if `requestParameters.userName` is absent).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates a console login profile for `luna` with `passwordResetRequired: false`. The password value is omitted from `requestParameters` (exact omission vs. masking behavior in CloudTrail has not been verified against a lab capture).

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRACOMALFOYBADGY2",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRACOMALFOYEXMP5",
    "userName": "draco"
  },
  "eventTime": "2026-04-15T23:33:25Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateLoginProfile",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-login-profile",
  "requestParameters": {
    "userName": "luna",
    "passwordResetRequired": false
  },
  "responseElements": {
    "loginProfile": {
      "userName": "luna",
      "createDate": "Apr 15, 2026, 11:33:25 PM",
      "passwordResetRequired": false
    }
  },
  "requestID": "90000000-0000-4000-8000-000010010000",
  "eventID": "90000000-0000-4000-8000-000010010001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
  }
}
```

### Sources

- [CreateLoginProfile API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateLoginProfile.html)
- [Managing passwords for IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_admin-change-user.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
