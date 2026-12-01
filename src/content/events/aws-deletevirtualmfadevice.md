---
title: DeleteVirtualMFADevice
description: Deletes an unassigned virtual MFA device resource.
tactics:
  - defense-impairment
techniques:
  - T1556.006
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Deletes a virtual MFA device. An assigned device must first be deactivated. The delete request therefore is not itself evidence that active MFA enforcement was removed at this moment.

### Security Context

Unauthorized cleanup can accompany MFA tampering (T1556.006), but removal of unassigned devices during replacement or offboarding is normal. This API does not enroll an attacker-controlled replacement or demonstrate that the user has no other device.

The mapping describes a possible adversarial use, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DeleteVirtualMFADevice`. IAM is a global service logged with `awsRegion: us-east-1`; review global-service event collection and retention rather than searching only a workload's Region. This audit record describes the request, not every downstream access outcome.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.serialNumber` | Device ARN; it does not independently establish the previously associated user. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute and correlate the caller's activity. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, global IAM recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Check failures; a `null` response alone does not prove success. |

### What to Investigate

1. Confirm approval and inspect errors, including `DeleteConflict`.
2. Recover the prior device association and locate [DeactivateMFADevice](/events/aws-deactivatemfadevice/) for the same serial number.
3. Check remaining devices and subsequent [CreateVirtualMFADevice](/events/aws-createvirtualmfadevice/) or [EnableMFADevice](/events/aws-enablemfadevice/) enrollment; distinguish legitimate replacement from unauthorized control.
4. Review sign-in and API activity around the actual deactivation interval, not only the later deletion.

### Sample Event

**Synthetic scenario.** Draco requests deletion of the fictional `draco-totp` virtual MFA device, assumed already deactivated, using a long-term IAM user access key. No replacement enrollment or loss of all MFA protection is demonstrated. No error fields are shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:13:21Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteVirtualMFADevice",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-virtual-mfa-device",
  "requestParameters": {
    "serialNumber": "arn:aws:iam::555123456789:mfa/draco-totp"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100000110",
  "eventID": "90000000-0000-4000-8000-000100000111",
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

- [DeleteVirtualMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteVirtualMFADevice.html)
- [MFA deactivation guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_disable.html)
- [IAM MFA devices](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
