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
reviewNote: "Documentation reviewed: September 30, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Changes the IAM caller’s own password, requiring the old and new passwords and compliance with the account password policy. It does not change the root password. An administrator uses UpdateLoginProfile to change another IAM user’s password.

### Security Context

An unauthorized change may impede the legitimate user’s password login (T1531) or support account manipulation (T1098). Routine password maintenance produces the same event. This does not remove MFA devices, rotate access keys, or establish that every existing session was revoked.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: ChangePassword`. Check `errorCode` and `errorMessage`; a null response alone does not establish success or failure. Include IAM global-service events in collection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Identifies the user whose password is changing; there is no target userName parameter. |
| `requestParameters` | Sensitive password arguments may be omitted; never expect readable passwords. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not a definitive attacker fingerprint. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, and timing with an approved workflow. Review failed attempts separately.
2. Verify the user’s authorization and expected password-maintenance workflow; inspect error details before claiming the password changed.
3. Correlate [ConsoleLogin](/events/aws-consolelogin/) and [UpdateLoginProfile](/events/aws-updateloginprofile/) activity to distinguish self-service from administrator resets.
4. Assess actual access disruption and credential changes separately; a password event does not prove a complete account takeover.

### Sample Event

**Synthetic scenario.** Draco calls ChangePassword. The sample omits password arguments and shows no outcome of later sign-in attempts; it does not establish that a legitimate owner was locked out.

Exact CloudTrail field presence, redaction, response nesting, and timestamp formatting have not been verified against a captured event. Sensitive values are omitted; examples do not prove authentication or downstream actions.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T18:51:02Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:21:07Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "ChangePassword",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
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
