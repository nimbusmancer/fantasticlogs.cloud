---
title: SendSerialConsoleSSHPublicKey
description: "Publishes an SSH key for a 60-second EC2 serial-console connection window."
tactics:
  - lateral-movement
techniques:
  - T1021.004
  - T1021.008
csp: AWS
service: AWS - EC2InstanceConnect
tags: ["AWS", "EC2InstanceConnect"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Publishes a public key for serial port `0`, the supported EC2 Serial Console port. The key remains available for 60 seconds to authenticate an SSH connection to the EC2 Serial Console service endpoint. The 60-second window governs authentication establishment, not the lifetime of an already established session. API success does not prove a connection or guest OS login.

### Security Context

Serial-console access traverses a cloud-native console path rather than the instance's VPC network interface or security groups. Supported Nitro-based running instances, regional account configuration, IAM permissions, and guest password/console login prerequisites still apply; transport access is not automatically an OS shell. T1021.004 and T1021.008 apply contextually to unauthorized SSH/direct cloud VM console access; routine boot recovery generates the same event.

### Log Source

AWS CloudTrail management event with `eventSource: ec2-instance-connect.amazonaws.com` and `eventName: SendSerialConsoleSSHPublicKey`. Check `errorCode`, `errorMessage`, and `responseElements.success`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceId` | Target EC2 instance; confirm Nitro support and ownership. |
| `requestParameters.serialPort` | Target serial port (`0` is the supported serial console port). |
| `requestParameters.sSHPublicKey` | Published public key; correlate its fingerprint with client and host evidence. |
| `responseElements.success` | Key publication result, not proof of an established console login. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected key-push attempts from accepted publications. |

### What to Investigate

1. Confirm the outcome and compare the caller, target instance, and timing with an approved workflow. Review failed attempts separately.
2. Confirm authorization and whether regional serial console access was enabled beforehand ([EnableSerialConsoleAccess](/events/aws-enableserialconsoleaccess/)).
3. Correlate the 60-second publication window with guest console authentication logs and OS-level serial login/single-user recovery configuration.
4. Investigate subsequent host activity and any persistent guest changes separately.

### Sample Event

**Synthetic scenario.** Draco publishes an illustrative ED25519 public test key to serial port `0` of `i-0fedcba9876543210` using a long-term IAM user access key, and the API reports `success: true`. No established connection, guest login, or persistent host modification is shown. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:21:50Z",
  "eventSource": "ec2-instance-connect.amazonaws.com",
  "eventName": "SendSerialConsoleSSHPublicKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2-instance-connect.send-serial-console-ssh-public-key",
  "requestParameters": {
    "instanceId": "i-0fedcba9876543210",
    "serialPort": 0,
    "sSHPublicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea synthetic-public-test-key"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000110101000",
    "success": true
  },
  "requestID": "90000000-0000-4000-8000-000110101000",
  "eventID": "90000000-0000-4000-8000-000110101001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2-instance-connect.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [SendSerialConsoleSSHPublicKey API](https://docs.aws.amazon.com/ec2-instance-connect/latest/APIReference/API_SendSerialConsoleSSHPublicKey.html)
- [EC2 Serial Console prerequisites](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html)
- [EC2 Instance Connect CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-cloudtrail.html)
- [MITRE ATT&CK T1021.004](https://attack.mitre.org/techniques/T1021/004/)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
