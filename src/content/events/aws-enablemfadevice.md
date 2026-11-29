---
title: EnableMFADevice
description: "Associates and activates a virtual or hardware MFA device with an IAM user."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.005
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; authenticationCode redaction vs. omission requires lab capture."
---

### Event

Binds an existing virtual or hardware MFA device (`serialNumber`) to an IAM user (`userName`) by verifying two consecutive time-based one-time authentication codes (`authenticationCode1` and `authenticationCode2`). While `CreateVirtualMFADevice` only creates an unassigned MFA resource, `EnableMFADevice` is the operation that actually enrolls MFA onto the target user (up to eight MFA devices per IAM user).

### Security Context

An adversary with IAM user-management permissions can enroll an attacker-controlled virtual MFA device onto a compromised IAM user — or a dormant user that lacked MFA — to satisfy `aws:MultiFactorAuthPresent` policy conditions and establish persistent authenticated access (T1098.005 — Device Registration). Legitimate user onboarding and MFA device replacement generate the same event.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: EnableMFADevice`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in collection. CloudTrail does not log the submitted TOTP codes (`authenticationCode1`/`authenticationCode2` are omitted or redacted). Check `errorCode` and `errorMessage`; `responseElements: null` alone does not prove failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.userName` | Target IAM user receiving the MFA device; distinguish from `userIdentity.userName`. |
| `requestParameters.serialNumber` | Virtual MFA ARN or hardware serial number being bound to the user. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; flag admin or external-IP callers enrolling MFA on another user or a service account. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `InvalidAuthenticationCode` or `LimitExceeded` rejections from completed enrollment. |

### What to Investigate

1. Confirm the enrollment out of band with the owner of `requestParameters.userName` and compare with onboarding or device-replacement tickets.
2. Correlate the preceding [CreateVirtualMFADevice](/events/aws-createvirtualmfadevice/) call matching `requestParameters.serialNumber` and check whether an existing legitimate device was removed via [DeactivateMFADevice](/events/aws-deactivatemfadevice/).
3. Inspect `ListMFADevices` on the target user to detect unexpected secondary MFA devices added quietly alongside a user's real device.
4. Review subsequent [ConsoleLogin](/events/aws-consolelogin/) and [GetSessionToken](/events/aws-getsessiontoken/) calls using the newly enrolled MFA serial number.

### Sample Event

**Synthetic scenario.** Draco binds the virtual MFA device `arn:aws:iam::555123456789:mfa/backup-totp` to `draco` using a long-term IAM user access key. The one-time authentication codes are omitted from CloudTrail; exact omission versus redaction markers remain unverified against a captured event.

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
  "eventTime": "2026-04-15T19:14:22Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "EnableMFADevice",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.enable-mfa-device",
  "requestParameters": {
    "userName": "draco",
    "serialNumber": "arn:aws:iam::555123456789:mfa/backup-totp"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000080",
  "eventID": "90000000-0000-4000-8000-000200000081",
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

- [EnableMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_EnableMFADevice.html)
- [IAM MFA devices](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098.005](https://attack.mitre.org/techniques/T1098/005/)
