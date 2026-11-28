---
title: ChangePassword
description: "Changes the calling IAM user’s console password."
tactics:
  - persistence
  - impact
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Changes the calling IAM user’s own console password, requiring both the old and new passwords and compliance with the account password policy. It does not change the root password. An administrator uses `UpdateLoginProfile` to change another IAM user’s password.

### Security Context

An unauthorized password change may lock out the legitimate user (`T1531`) or support account manipulation (`T1098`). Routine self-service password rotation produces the same event. Changing the password does not remove MFA devices, rotate access keys, or revoke all existing sessions.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: ChangePassword`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. CloudTrail omits sensitive password arguments (`requestParameters: null`), and `responseElements: null` is normal on success—always inspect `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Identifies the IAM user whose password is changing; there is no separate target `userName` parameter. |
| `requestParameters` | Recorded as `null` because CloudTrail omits `OldPassword` and `NewPassword`. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not a definitive attacker fingerprint. |
| `errorCode`, `errorMessage` | Distinguish failed attempts (policy violation or wrong current password) from completed changes. |

### What to Investigate

1. Confirm the outcome and compare the caller, IP, and timing with expected user activity. Review failed attempts separately.
2. Correlate [ConsoleLogin](/events/aws-consolelogin/) and [UpdateLoginProfile](/events/aws-updateloginprofile/) activity to distinguish self-service rotation from administrator resets.
3. Check for accompanying credential or MFA changes ([CreateAccessKey](/events/aws-createaccesskey/), [DeactivateMFADevice](/events/aws-deactivatemfadevice/)) and assess actual user impact separately.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) calls `ChangePassword` via CLI. Password parameters are omitted (`requestParameters: null`), and this record does not establish whether the legitimate owner lost access. Exact CloudTrail field presence has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:21:07Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "ChangePassword",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.change-password",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000000000111",
  "eventID": "90000000-0000-4000-8000-000000001000",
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

- [ChangePassword API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ChangePassword.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
