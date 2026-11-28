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
reviewNote: "Documentation reviewed: September 30, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Creates a virtual MFA device and returns enrollment material to the caller. EnableMFADevice is a separate operation that associates it with a user. The device name does not identify an association, and creation does not replace an existing MFA device.

### Security Context

Creating a device can prepare unauthorized MFA enrollment, contextually related to T1098.005. Normal enrollment is common. Possession of an MFA seed alone does not grant access or survive a password reset as a complete authentication method; IAM supports multiple MFA devices, so an additional device does not automatically lock out the owner.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: CreateVirtualMFADevice`. Check `errorCode` and `errorMessage`; a null response alone does not establish success or failure. Include IAM global-service events in collection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.virtualMFADeviceName, path` | Requested device identity, not the associated user. |
| `responseElements.virtualMFADevice.serialNumber` | Device ARN for later EnableMFADevice correlation; seed material is sensitive. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not a definitive attacker fingerprint. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, and timing with an approved workflow. Review failed attempts separately.
2. Match creation to an enrollment request and inspect the caller; do not infer ownership from the device name.
3. Find a subsequent EnableMFADevice for the same serial number and identify the target user. Creation alone leaves enrollment incomplete.
4. Inspect existing devices and [DeactivateMFADevice](/events/aws-deactivatemfadevice/) activity, then correlate authentication evidence. Do not request or expose the seed.

### Sample Event

**Synthetic scenario.** Draco creates draco-totp. No enablement or removal of another device is shown, so the sample does not establish enrollment or lockout.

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
  "eventTime": "2026-04-16T01:44:21Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateVirtualMFADevice",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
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
