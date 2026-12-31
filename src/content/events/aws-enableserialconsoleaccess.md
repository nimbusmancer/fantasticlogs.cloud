---
title: EnableSerialConsoleAccess
description: "Enables EC2 Serial Console access for the account in the current Region."
tactics:
  - lateral-movement
techniques:
  - T1021.008
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Enables the regional account setting for EC2 Serial Console access. It does not publish a key, establish a connection, or configure guest login. AWS Organizations declarative policies can manage this setting and prevent an account-level change.

### Security Context

An unexpected enablement may prepare an unauthorized direct cloud VM console path (contextual T1021.008), while instance troubleshooting is a common approved reason. IAM permissions, supported Nitro-based running instances, and guest prerequisites still apply. The serial path does not depend on ordinary instance SSH network reachability, but enablement alone is not a successful bypass or login.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: EnableSerialConsoleAccess`. Check `errorCode` and `errorMessage`; a `null` response alone does not establish success or failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `awsRegion`, `recipientAccountId` | Regional account scope of the serial-console setting. |
| `responseElements.EnableSerialConsoleAccessResponse.serialConsoleAccessEnabled` | Reported enabled state (`true`/`false`) inside the EC2 Query XML response wrapper (requests serialize as `requestParameters.EnableSerialConsoleAccessRequest: ""`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `requestID`, `eventID` | Timeline and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied or centrally managed policy rejections from success. |

### What to Investigate

1. Confirm the outcome and compare the caller, target Region, and timing with an approved workflow. Review failed attempts separately.
2. Verify regional access status (`GetSerialConsoleAccessStatus`) and whether an AWS Organizations declarative policy manages it.
3. Match the change to an approved troubleshooting task and supported target instance; inspect permissions and guest configuration.
4. Correlate [SendSerialConsoleSSHPublicKey](/events/aws-sendserialconsolesshpublickey/) and connection evidence. Do not infer host access from enablement alone.

### Sample Event

**Synthetic scenario.** Draco enables EC2 Serial Console access in `us-east-1` using a long-term IAM user access key, and the illustrative response reports `true`. The record contains no target instance or connection. Sample is synthetic and not lab-captured.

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
  "eventTime": "2026-04-15T21:01:47Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "EnableSerialConsoleAccess",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.enable-serial-console-access",
  "requestParameters": {
    "EnableSerialConsoleAccessRequest": ""
  },
  "responseElements": {
    "EnableSerialConsoleAccessResponse": {
      "xmlns": "http://ec2.amazonaws.com/doc/2016-11-15/",
      "requestId": "90000000-0000-4000-8000-000100111000",
      "serialConsoleAccessEnabled": true
    }
  },
  "requestID": "90000000-0000-4000-8000-000100111000",
  "eventID": "90000000-0000-4000-8000-000100111001",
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

- [EnableSerialConsoleAccess API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_EnableSerialConsoleAccess.html)
- [Configure access to EC2 Serial Console](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-access-to-serial-console.html)
- [EC2 Serial Console prerequisites](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
