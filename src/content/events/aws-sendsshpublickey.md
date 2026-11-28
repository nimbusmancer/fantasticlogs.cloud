---
title: SendSSHPublicKey
description: "Publishes a temporary SSH key through EC2 Instance Connect."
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

Publishes an ephemeral SSH public key for the specified EC2 instance and OS user for 60 seconds via EC2 Instance Connect. The guest must have the EC2 Instance Connect package installed and configured, and the client requires network reachability to SSH (directly or via an EC2 Instance Connect Endpoint). The 60-second window governs authentication establishment, not session duration. API success does not prove an SSH login occurred.

### Security Context

The caller's IAM authorization, target OS user (`instanceOSUser`), guest SSH configuration, and VPC network controls all govern whether login succeeds. Publishing a temporary key is not proof of a persistent `authorized_keys` modification. T1021.004 and T1021.008 apply contextually to unauthorized SSH/cloud-native VM access; routine administration generates this event.

### Log Source

AWS CloudTrail management event with `eventSource: ec2-instance-connect.amazonaws.com` and `eventName: SendSSHPublicKey`. Check `errorCode`, `errorMessage`, and `responseElements.success`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceId`, `requestParameters.availabilityZone` | Target EC2 instance and Availability Zone. |
| `requestParameters.instanceOSUser` | Target Linux OS user account (for example, `ec2-user` or `ubuntu`). |
| `requestParameters.sSHPublicKey` | Published ephemeral public key; correlate its fingerprint with guest `sshd` logs. |
| `responseElements.success` | Key publication result, not proof of an authenticated SSH session. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected key-push attempts from accepted publications. |

### What to Investigate

1. Confirm the outcome and compare the caller, target instance, `instanceOSUser`, and timing with an approved workflow. Review failed attempts separately.
2. Correlate the 60-second publication window with VPC Flow Logs, security groups, and guest SSH authentication logs (`/var/log/secure` or `/var/log/auth.log`).
3. Check whether an EC2 Instance Connect Endpoint (`OpenTunnel`) was also used to bypass public-IP requirements.
4. Investigate subsequent host activity and compare [ImportKeyPair](/events/aws-importkeypair/) or [CreateKeyPair](/events/aws-createkeypair/) activity without assuming temporary key pushes modify `authorized_keys`.

### Sample Event

**Synthetic scenario.** Draco publishes an illustrative ED25519 public test key for `ec2-user` on `i-0123456789abcdef0` using a long-term IAM user access key, and the API reports `success: true`. No established SSH connection, guest login, or persistent host modification is shown. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:24:13Z",
  "eventSource": "ec2-instance-connect.amazonaws.com",
  "eventName": "SendSSHPublicKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2-instance-connect.send-ssh-public-key",
  "requestParameters": {
    "instanceId": "i-0123456789abcdef0",
    "instanceOSUser": "ec2-user",
    "sSHPublicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea synthetic-public-test-key",
    "availabilityZone": "us-east-1a"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000110101010",
    "success": true
  },
  "requestID": "90000000-0000-4000-8000-000110101010",
  "eventID": "90000000-0000-4000-8000-000110101011",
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

- [SendSSHPublicKey API](https://docs.aws.amazon.com/ec2-instance-connect/latest/APIReference/API_SendSSHPublicKey.html)
- [Connect to your Linux instance using EC2 Instance Connect](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-methods.html)
- [EC2 Instance Connect CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-cloudtrail.html)
- [MITRE ATT&CK T1021.004](https://attack.mitre.org/techniques/T1021/004/)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
