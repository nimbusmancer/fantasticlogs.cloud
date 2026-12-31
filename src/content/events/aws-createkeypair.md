---
title: CreateKeyPair
description: "Creates an EC2 key pair and returns its private key to the API caller."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.004
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a regional EC2 key pair and returns the generated private key (`keyMaterial`) once to the API caller. Creating a key pair does **not** install the key into existing EC2 instances' `authorized_keys` files; it only applies to newly launched instances referencing `keyName` (or Windows Administrator password decryption for RSA keys).

### Security Context

Unauthorized key-pair creation can prepare SSH persistence for newly launched or cloned instances (`T1098.004`). Routine infrastructure provisioning uses the same API, and registering a key pair alone does not prove host access or SSH lateral movement.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateKeyPair`. CloudTrail logs `keyPairId` and `keyFingerprint` in `responseElements` and preserves `responseElements.keyMaterial` with the literal redacted placeholder `"<sensitiveDataRemoved>"`. Check `errorCode` and `errorMessage` (and `DryRunOperation`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Calling principal and credential context. |
| `requestParameters.keyName`, `requestParameters.keyType`, `requestParameters.keyFormat` | Regional key-pair name, algorithm (`rsa` / `ed25519`), and private-key format. |
| `responseElements.keyPairId`, `responseElements.keyFingerprint`, `responseElements.keyMaterial` | Created key-pair ID and fingerprint; CloudTrail redacts `keyMaterial` to `"<sensitiveDataRemoved>"`. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not a definitive attacker fingerprint. |
| `errorCode`, `errorMessage` | Distinguish failed or dry-run calls from created key pairs. |

### What to Investigate

1. Confirm the outcome and match the caller, key name, and timing to approved provisioning.
2. Search subsequent `RunInstances` events referencing `requestParameters.keyName` to identify newly launched hosts using this key.
3. Correlate [ImportKeyPair](/events/aws-importkeypair/) and [SendSSHPublicKey](/events/aws-sendsshpublickey/) if investigating existing-host SSH access, plus host SSH authentication logs.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates RSA key pair `draco-backup-666`. CloudTrail redacts `responseElements.keyMaterial` to `"<sensitiveDataRemoved>"`, and this record does not show any EC2 launch or host login. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T23:21:08Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateKeyPair",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-key-pair",
  "requestParameters": {
    "keyName": "draco-backup-666",
    "keyType": "rsa",
    "keyFormat": "pem"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000010001110",
    "keyName": "draco-backup-666",
    "keyFingerprint": "1f:51:ae:28:bf:89:e9:d8:1f:25:5d:37:2d:7d:b8:ca:9f:f5:f1:6f",
    "keyMaterial": "<sensitiveDataRemoved>",
    "keyPairId": "key-0123456789abcdef0"
  },
  "requestID": "90000000-0000-4000-8000-000010001110",
  "eventID": "90000000-0000-4000-8000-000010001111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [CreateKeyPair API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-key-pairs.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
