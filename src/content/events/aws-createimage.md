---
title: CreateImage
description: "Starts creation of an EBS-backed AMI from an EC2 instance."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1530
  - T1578.001
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates an EBS-backed AMI from a running or stopped EC2 instance, implicitly snapshotting attached EBS volumes specified in block-device mappings. It does not capture running memory or instance-store volumes. Setting `noReboot: true` avoids rebooting the instance (reducing host disruption) at the risk of filesystem inconsistency.

### Security Context

Unauthorized AMI creation can stage collection of sensitive host disks (`T1530`) or duplicate a workload's volumes offline to inspect credentials and secrets without triggering host EDR (`T1578.001`). Approved golden-image builds and backups use the same API routinely. Creation alone does not share the AMI externally.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateImage`. Check `errorCode`/`errorMessage` and follow the returned `imageId`. Note that EC2 creates the backing EBS snapshots internally on the backend (with descriptions such as `Created by CreateImage(i-...) for ami-...`) and does **not** emit separate user-attributed `CreateSnapshot` CloudTrail management events—inspect `DescribeImages` block-device mappings to identify the backing snapshot IDs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceId`, `requestParameters.name`, `requestParameters.noReboot` | Source EC2 instance, AMI name, and whether instance reboot was suppressed. |
| `responseElements.imageId` | Created AMI ID (`ami-*`) for correlating sharing, launch, or deregistration. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected or dry-run requests from accepted AMI creation. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target instance, and timing with approved imaging or backup workflows.
2. Inspect the source instance's role, attached EBS volumes, KMS encryption keys, and data sensitivity.
3. Follow `responseElements.imageId` to completion and check whether it was launched into another subnet/account or copied across Regions.
4. Correlate [ModifyImageAttribute](/events/aws-modifyimageattribute/) and [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/) for external sharing attempts.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates an AMI (`ami-0123456789abcdef0`) from `i-0123456789abcdef0` with `noReboot: true`. No external sharing or subsequent launch is shown. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T22:44:18Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateImage",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-image",
  "requestParameters": {
    "instanceId": "i-0123456789abcdef0",
    "name": "occamy-prod-debug-666",
    "description": "Debug image for OCCAMY pipeline troubleshooting",
    "noReboot": true
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000010001000",
    "imageId": "ami-0123456789abcdef0"
  },
  "requestID": "90000000-0000-4000-8000-000010001000",
  "eventID": "90000000-0000-4000-8000-000010001001",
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

- [CreateImage API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateImage.html)
- [Logging Amazon EC2 API calls with CloudTrail](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1578.001](https://attack.mitre.org/techniques/T1578/001/)
