---
title: CreateVirtualMFADevice
description: "Creates a virtual MFA device that must be enabled separately for an IAM user."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.005
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a virtual MFA device and returns its seed/QR enrollment material to the API caller. Associating the device with an IAM user requires a separate `EnableMFADevice` call. Creating a device does not replace or deactivate an existing MFA device.

### Security Context

Registering an unauthorized virtual MFA device can prepare persistent MFA enrollment for a compromised user (`T1098.005`), especially when combined with `EnableMFADevice` on a user that previously lacked MFA or already supports multiple MFA devices. Normal MFA setup uses the same API routinely.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateVirtualMFADevice`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. CloudTrail logs `responseElements.virtualMFADevice.serialNumber` while omitting sensitive `base32StringSeed` and `qRCodePNG` fields. Inspect `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context. |
| `requestParameters.virtualMFADeviceName`, `requestParameters.path` | Requested device name and optional path (does not identify the bound user until `EnableMFADevice`). |
| `responseElements.virtualMFADevice.serialNumber` | Device ARN for correlating subsequent `EnableMFADevice` and `ConsoleLogin` (`MFAIdentifier`). |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; not a definitive attacker fingerprint. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from created MFA devices. |

### What to Investigate

1. Confirm the outcome and compare the caller, device name, and timing with approved MFA enrollment.
2. Search for a subsequent [EnableMFADevice](/events/aws-enablemfadevice/) referencing `responseElements.virtualMFADevice.serialNumber` to identify which IAM user was bound to the device.
3. Check for nearby [DeactivateMFADevice](/events/aws-deactivatemfadevice/) or [DeleteVirtualMFADevice](/events/aws-deletevirtualmfadevice/) activity and correlate [ConsoleLogin](/events/aws-consolelogin/) (`additionalEventData.MFAIdentifier`).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates virtual MFA device `draco-totp`. Optional `requestParameters.path` was not supplied in this request, CloudTrail omits the TOTP seed/QR code, and no `EnableMFADevice` binding is shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T01:44:21Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateVirtualMFADevice",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-virtual-mfa-device",
  "requestParameters": {
    "virtualMFADeviceName": "draco-totp"
  },
  "responseElements": {
    "virtualMFADevice": {
      "serialNumber": "arn:aws:iam::555123456789:mfa/draco-totp"
    }
  },
  "requestID": "90000000-0000-4000-8000-000010100110",
  "eventID": "90000000-0000-4000-8000-000010100111",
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

- [CreateVirtualMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateVirtualMFADevice.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098.005](https://attack.mitre.org/techniques/T1098/005/)
