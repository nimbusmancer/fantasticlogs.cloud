---
title: RunInstances
description: "Launches one or more Amazon EC2 instances with specified AMI, sizing, network, user data, and optional IAM role."
tactics:
  - defense-impairment
  - impact
  - privilege-escalation
techniques:
  - T1578.002
  - T1496.001
  - T1548.005
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Launches one or more EC2 instances in the targeted Region using the specified `imageId`, `instanceType`, subnet/security groups, SSH `keyName`, optional `iamInstanceProfile` (triggering an `iam:PassRole` check), and optional bootstrap `userData`. CloudTrail redacts `userData` values to avoid exposing inline secrets.

### Security Context

Adversaries abuse `RunInstances` for three primary patterns: launching high-cost GPU or compute-optimized fleets (`p4d`, `p5`, `g5`, `c7i`) across unused Regions for Compute Hijacking / cryptojacking (`T1496.001`), spinning up rogue instances with permissive security groups or attacker SSH keys outside existing host controls and EDR agents (`T1578.002` — Create Cloud Instance), or attaching a privileged `iamInstanceProfile` via `iam:PassRole` (`T1548.005`) to escalate privileges by reading role credentials from IMDS. Normal autoscaling and provisioning invoke `RunInstances` continuously, so prioritize detections on unusual Regions, high-cost GPU instance types, anomalous `iamInstanceProfile` attachments, or unexpected callers.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: RunInstances`. Inspect `errorCode` (`UnauthorizedOperation`, `VcpuLimitExceeded`, `DryRunOperation`) and `responseElements.instancesSet` for launched instance IDs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceType`, `requestParameters.instancesSet` | Instance family/size (watch GPU/large compute types), AMI ID, and `minCount`/`maxCount`. |
| `requestParameters.iamInstanceProfile`, `requestParameters.instancesSet.items[].keyName` | Optional attached IAM role profile (`arn` or `name`, triggering an inline `iam:PassRole` check) and SSH key pair (nested inside `instancesSet.items[]`, not top-level). |
| `requestParameters.metadataOptions`, `requestParameters.userData` | Whether IMDSv2 (`httpTokens: required`) was disabled and whether bootstrap script user data was passed (redacted in CloudTrail). |
| `responseElements.instancesSet` | Created `instanceId` values, private/public IPs, subnet, and security-group associations. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish Auto Scaling service roles from interactive IAM users. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region (watch newly enabled or rarely used Regions), account, and correlation IDs. |
| `errorCode`, `errorMessage` | Quota errors (`InstanceLimitExceeded`, `VcpuLimitExceeded`) are strong early indicators of automated cryptojacking waves. |

### What to Investigate

1. Confirm whether the caller, Region, AMI (`imageId`), and `instanceType` match approved deployment automation or IaC pipelines.
2. Check for bursts of `RunInstances` calls or `VcpuLimitExceeded` errors across multiple Regions (or right after [EnableRegion](/events/aws-enableregion/)).
3. Inspect any attached `iamInstanceProfile` (remember `iam:PassRole` is an inline IAM check, not a separate CloudTrail event—see [PassRole](/events/aws-passrole/)), SSH key ([CreateKeyPair](/events/aws-createkeypair/) / [ImportKeyPair](/events/aws-importkeypair/)), security groups ([AuthorizeSecurityGroupIngress](/events/aws-authorizesecuritygroupingress/)), and `userData` (`DescribeInstanceAttribute`).
4. Correlate subsequent CloudTrail calls made by the instance's `AssumedRole` (where the `instanceId` appears as the session-name suffix in `userIdentity.arn` and `userIdentity.principalId`) and later [TerminateInstances](/events/aws-terminateinstances/) anti-forensics cleanup.

### Sample Event

**Synthetic scenario.** Draco launches four `g5.12xlarge` GPU instances in `ap-east-1` with a custom key pair and redacted `userData` using a long-term IAM user access key (optional `requestParameters.iamInstanceProfile` is omitted because this launch does not attach an IAM instance profile, and `responseElements.instancesSet.items` is truncated to one representative `pending` instance entry out of the four requested). The record does not prove cryptomining execution without host/network telemetry. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:12:44Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "RunInstances",
  "awsRegion": "ap-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.run-instances",
  "requestParameters": {
    "instancesSet": {
      "items": [
        {
          "imageId": "ami-0123456789abcdef0",
          "minCount": 4,
          "maxCount": 4,
          "keyName": "draco-persistence-key"
        }
      ]
    },
    "instanceType": "g5.12xlarge",
    "userData": "<sensitiveDataRemoved>",
    "metadataOptions": {
      "httpTokens": "optional"
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000200000110",
    "instancesSet": {
      "items": [
        {
          "instanceId": "i-0123456789abcdef1",
          "imageId": "ami-0123456789abcdef0",
          "instanceState": {
            "code": 0,
            "name": "pending"
          },
          "instanceType": "g5.12xlarge",
          "keyName": "draco-persistence-key"
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000110",
  "eventID": "90000000-0000-4000-8000-000200000111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.ap-east-1.amazonaws.com"
  }
}
```

### Sources

- [RunInstances API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1578.002](https://attack.mitre.org/techniques/T1578/002/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
