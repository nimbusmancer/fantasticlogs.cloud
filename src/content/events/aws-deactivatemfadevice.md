---
title: DeactivateMFADevice
description: Deactivates a specified MFA device and removes its association with a user.
tactics:
  - defense-impairment
  - persistence
techniques:
  - T1556.006
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deactivates the specified MFA device and disassociates it from the target IAM user—or, when called with `UserName` omitted inside an `sts:AssumeRoot` session (`IAMDeleteRootUserCredentials`), from a member account's root user. `UserName` is optional (`Required: No`) and defaults to the calling principal when omitted. Removing one device does not establish that all MFA devices (IAM supports multiple devices per user) or policy-enforced MFA requirements are gone.

### Security Context

Unauthorized MFA deactivation weakens authentication controls and can enable persistent password-only access to a compromised account (`T1556.006`). Device replacement, loss recovery, and offboarding are routine legitimate uses. A caller modifying their own device is not inherently malicious.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: DeactivateMFADevice`. IAM is a global service logged in `us-east-1`; ensure IAM global-service events are collected. Check `errorCode` and `errorMessage` (`responseElements: null` is normal on success).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.userName` | Optional target IAM user (may match or differ from `userIdentity.userName`, or be omitted to target the calling principal—including centralized member-account root MFA removal via `AssumeRoot`, where `userIdentity.type: Root` and `userIdentity.sessionContext.assumedRoot: "true"`). |
| `requestParameters.serialNumber` | Specific MFA device serial number or virtual MFA ARN. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute and correlate the caller’s activity. |
| `recipientAccountId`, `awsRegion`, `eventID`, `requestID` | Account, recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed deactivation. |

### What to Investigate

1. Confirm the approved recovery or offboarding ticket and inspect errors before inferring successful deactivation.
2. Check the target’s remaining MFA devices via `ListMFADevices` and review IAM policies enforcing `aws:MultiFactorAuthPresent`.
3. Correlate with [DeleteVirtualMFADevice](/events/aws-deletevirtualmfadevice/) and [CreateVirtualMFADevice](/events/aws-createvirtualmfadevice/) to verify who controls any replacement.
4. Review [ConsoleLogin](/events/aws-consolelogin/) (`additionalEventData.MFAUsed`), [AssumeRoot](/events/aws-assumeroot/) (if `requestParameters.userName` is omitted on a `Root` caller), and subsequent API activity.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) deactivates virtual MFA device `draco-totp` on his own account. Remaining MFA devices and later sign-in attempts are not shown. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:11:34Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeactivateMFADevice",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.deactivate-mfa-device",
  "requestParameters": {
    "userName": "draco",
    "serialNumber": "arn:aws:iam::555123456789:mfa/draco-totp"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011001000",
  "eventID": "90000000-0000-4000-8000-000011001001",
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

- [DeactivateMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeactivateMFADevice.html)
- [MFA deactivation guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_disable.html)
- [IAM MFA devices](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
