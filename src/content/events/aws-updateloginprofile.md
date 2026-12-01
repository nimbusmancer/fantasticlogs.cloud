---
title: UpdateLoginProfile
description: "Updates an IAM user console password or password-reset requirement."
tactics:
  - persistence
  - privilege-escalation
  - impact
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; password field omission vs. redaction when supplied requires lab capture."
---

### Event

Updates an existing IAM user's console login profile. Both `password` and `passwordResetRequired` are optional request fields, so a reset-requirement change alone is not proof of a password replacement. This administrative operation is distinct from a user changing their own password with `ChangePassword`.

### Security Context

An unauthorized password replacement can enable persistent access or effective privilege escalation when targeting a higher-privileged IAM user via `requestParameters.userName` (T1098), or deny the legitimate user console password access (T1531). Approved password resets are routine; an event changing only `passwordResetRequired` does not establish either outcome. While this operation attaches no new IAM policies to the target user, does not remove MFA devices, and does not rotate access keys, resetting a privileged user's password can elevate the caller's effective access once followed by console sign-in.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: UpdateLoginProfile`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in collection rather than searching only a workload's Region. CloudTrail never logs plaintext password values (`password` is omitted or redacted). Check `errorCode` and `errorMessage`; `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; distinguish the caller from the target user. |
| `requestParameters.userName` | Target IAM user whose login profile changed; distinguish from `userIdentity.userName`. |
| `requestParameters.passwordResetRequired` | Whether the user must change the password at next sign-in; `false` does not bypass MFA. |
| `requestParameters.password` | Sensitive input omitted or redacted in CloudTrail; absence does not distinguish a reset-flag-only call from a password reset unless confirmed. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed updates. |

### What to Investigate

1. Confirm the request outcome, calling identity, account, and approved change. A recorded attempt is not necessarily a completed change.
2. Check the approved onboarding or help-desk reset ticket and verify whether the target user's password was actually changed.
3. Inspect MFA configuration and existing permissions separately. Do not assume this event disables MFA, revokes API keys, or invalidates active console/STS sessions.
4. Correlate [CreateLoginProfile](/events/aws-createloginprofile/), [ChangePassword](/events/aws-changepassword/), [ConsoleLogin](/events/aws-consolelogin/), and [DeactivateMFADevice](/events/aws-deactivatemfadevice/) activity.

### Sample Event

**Synthetic scenario.** Draco sets `passwordResetRequired: false` on `hermione`'s login profile using a long-term IAM user access key. No `password` field appears in CloudTrail; exact field omission versus redaction behavior when a new password is supplied remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:54:42Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "UpdateLoginProfile",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.update-login-profile",
  "requestParameters": {
    "userName": "hermione",
    "passwordResetRequired": false
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000111010000",
  "eventID": "90000000-0000-4000-8000-000111010001",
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

- [UpdateLoginProfile API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateLoginProfile.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
