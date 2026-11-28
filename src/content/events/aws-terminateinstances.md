---
title: TerminateInstances
description: "Terminates EC2 instances, with storage impact determined by their configuration."
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485
  - T1578.003
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Terminates the specified EC2 instances asynchronously. Instance-store data is lost; attached EBS volumes are deleted or retained according to each block-device mapping's `DeleteOnTermination` setting. EBS snapshots remain separate. Termination protection (`DisableApiTermination`) can block actions, and multi-instance requests involving protected instances across Availability Zones can produce mixed outcomes. Auto Scaling groups may launch replacement instances.

### Security Context

Unauthorized termination can disrupt production workloads and destroy unretained volume data (T1485), or remove adversary-created or compromised compute instances to destroy forensic evidence (T1578.003 — Delete Cloud Instance). Routine Auto Scaling and lifecycle retirement generate the same API. Resource IDs alone do not prove backup destruction, and `shutting-down` is not final completion.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: TerminateInstances`. Check `errorCode`, `errorMessage`, and subsequent instance state; `shutting-down` indicates acceptance rather than completed termination.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instancesSet` | All targeted instance IDs; resolve each workload independently. |
| `responseElements.instancesSet` | Per-instance `previousState` and `currentState` transitions. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `OperationNotPermitted` (termination protection) or dry-run errors from accepted terminations. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target instances, and timing with approved lifecycle or Auto Scaling workflows. Review failed attempts separately.
2. Verify termination protection settings, workload ownership, and whether the terminated instance had recently been created or modified by the same caller (anti-forensics / T1578.003).
3. Check final instance states, instance-store usage, `DeleteOnTermination` settings, surviving EBS volumes, and snapshots.
4. Correlate [DeleteVolume](/events/aws-deletevolume/), [DeleteSnapshot](/events/aws-deletesnapshot/), and application health, including Auto Scaling replacement instances.

### Sample Event

**Synthetic scenario.** Draco requests termination of two EC2 instances using a long-term IAM user access key, and both responses transition from `running` to `shutting-down`. The sample does not establish their operational roles, `DeleteOnTermination` settings, or recovery loss. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:14:51Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "TerminateInstances",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.terminate-instances",
  "requestParameters": {
    "instancesSet": {
      "items": [
        {
          "instanceId": "i-0fedcba9876543210"
        },
        {
          "instanceId": "i-0123456789abcdef0"
        }
      ]
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000110111110",
    "instancesSet": {
      "items": [
        {
          "instanceId": "i-0fedcba9876543210",
          "currentState": {
            "code": 32,
            "name": "shutting-down"
          },
          "previousState": {
            "code": 16,
            "name": "running"
          }
        },
        {
          "instanceId": "i-0123456789abcdef0",
          "currentState": {
            "code": 32,
            "name": "shutting-down"
          },
          "previousState": {
            "code": 16,
            "name": "running"
          }
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000110111110",
  "eventID": "90000000-0000-4000-8000-000110111111",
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

- [TerminateInstances API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_TerminateInstances.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1578.003](https://attack.mitre.org/techniques/T1578/003/)
