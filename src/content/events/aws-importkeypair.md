---
title: ImportKeyPair
description: "Registers an existing public key as an EC2 key pair."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.004
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Imports public key material as a regional EC2 key pair. The caller retains the separately generated private key; importing does not upload or recover it. Neither `ImportKeyPair` nor `CreateKeyPair` installs a key into existing guest `authorized_keys` files; launch configuration or a separate host change is needed. EC2 key pairs can support Linux SSH or Windows password decryption, depending on key type and platform.

### Security Context

Unauthorized key preparation can support persistence when a key is actually installed for host authentication. T1098.004 is contextual to that later use; registering a key alone is not SSH lateral movement. Routine provisioning is common, and host/network access still matters.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: ImportKeyPair`. CloudTrail populates `responseElements.keyPairId` and `keyFingerprint` on success, while `errorCode` and `errorMessage` (including `DryRunOperation`) explain failed calls where `responseElements` is `null`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.keyName` | Regional key-pair name; not proof of deployment to a host. |
| `requestParameters.publicKeyMaterial` | Imported base64 public key; inspect encoding and fingerprint without treating it as a private key. |
| `responseElements.keyPairId`, `responseElements.keyFingerprint` | Correlation identifiers; CloudTrail does not store a private key. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected imports from registered key pairs. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, and timing with an approved workflow. Review failed attempts separately.
2. Match the caller and key ownership to approved provisioning. Determine whether the intended platform supports the key type (RSA vs. ED25519).
3. Find `RunInstances` launches referencing this key and separate evidence of changes to existing hosts; creating or importing a key does not update running instances automatically.
4. Correlate [CreateKeyPair](/events/aws-createkeypair/), [SendSSHPublicKey](/events/aws-sendsshpublickey/), and actual SSH authentication where relevant.

### Sample Event

**Synthetic scenario.** Draco registers an illustrative ED25519 public test key as `draco-persistence-key` using a long-term IAM user access key. No matching launch or SSH session is shown; the example public key must never be used for real access. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T22:02:17Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "ImportKeyPair",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.import-key-pair",
  "requestParameters": {
    "keyName": "draco-persistence-key",
    "publicKeyMaterial": "c3NoLWVkMjU1MTkgQUFBQUMzTnphQzFsWkRJMU5URTVBQUFBSU5kYW1BR0NzUXEzMVV2KzA4bGtCem9PNFhMejJxWWpKYThDR21qM0IxRWEgc3ludGhldGljLXB1YmxpYy10ZXN0LWtleQ=="
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000101001010",
    "keyName": "draco-persistence-key",
    "keyFingerprint": "bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8",
    "keyPairId": "key-0badcafe000000666"
  },
  "requestID": "90000000-0000-4000-8000-000101001010",
  "eventID": "90000000-0000-4000-8000-000101001011",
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

- [ImportKeyPair API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html)
- [Amazon EC2 key pairs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-key-pairs.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
