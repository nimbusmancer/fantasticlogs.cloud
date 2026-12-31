---
title: CreateInstanceExportTask
description: "Starts an eligible EC2 instance export to an S3 bucket."
tactics:
  - collection
techniques:
  - T1530
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; EC2 exportToS3 nesting awaits lab capture."
---

### Event

Starts an asynchronous VM export of an eligible EC2 instance to an S3 bucket. The destination bucket must belong to the exporting account and be in the export Region, with the documented VM Import/Export ACL configuration (Bucket owner enforced Object Ownership is not supported) and without SSE-KMS encryption (only unencrypted or SSE-S3 buckets are supported). `CreateInstanceExportTask` only supports eligible previously imported instances—native/AWS-provided third-party software (such as Windows, SQL Server, and AWS Marketplace instances) fails with `Client.NotExportable`, and instances with encrypted EBS volumes, instance-store mappings, multiple volumes, volumes larger than 1 TiB, or more than one network interface are ineligible.

### Security Context

Unauthorized VM export can stage a full disk image into S3 for offline collection (`T1530`). Because export targets a same-account bucket, this event alone is not cross-account transfer; legitimate migrations use the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateInstanceExportTask`. Check `errorCode`/`errorMessage` and follow the returned `exportTaskId` via `DescribeExportTasks`; `state: active` is not a finished export.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceId`, `requestParameters.targetEnvironment` | Target EC2 instance and virtualization format (`vmware`, `citrix`, `microsoft`). |
| `requestParameters.exportToS3` | Same-account S3 bucket, prefix, disk format, and container format. |
| `responseElements.exportTask` | Export task ID (`export-i-*`), status (`active`), and output S3 key. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected/ineligible export attempts from started tasks. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target instance, and timing with approved migration work. Review failed attempts separately.
2. Verify instance eligibility, requested disk/container format, and business justification.
3. Confirm destination bucket ownership, Region, ACL configuration, and final `DescribeExportTasks` outcome.
4. Correlate S3 [GetObject](/events/aws-getobject/) or [CopyObject](/events/aws-copyobject/) activity on the exported `.ova`/image object before claiming data left the account—noting that S3 `GetObject` and `CopyObject` are opt-in CloudTrail Data Events (`AWS::S3::Object`) absent from default management-event trails and Event history, so check S3 Server Access Logs or verify Data Events were enabled before concluding the export was not downloaded.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) initiates a VMware OVA export of `i-0123456789abcdef0` to same-account bucket `occamy-vm-exports-staging`. The `active` response does not prove a finished export or subsequent download. Exact EC2 `exportToS3` / `exportToS3Task` nesting has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T22:55:43Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateInstanceExportTask",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-instance-export-task",
  "requestParameters": {
    "description": "Maintenance export",
    "instanceId": "i-0123456789abcdef0",
    "targetEnvironment": "vmware",
    "exportToS3": {
      "diskImageFormat": "VMDK",
      "containerFormat": "ova",
      "s3Bucket": "occamy-vm-exports-staging",
      "s3Prefix": "exports/"
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000010001010",
    "exportTask": {
      "exportTaskId": "export-i-0123456789abcdef0",
      "description": "Maintenance export",
      "state": "active",
      "statusMessage": "Running",
      "instanceExport": {
        "instanceId": "i-0123456789abcdef0",
        "targetEnvironment": "vmware"
      },
      "exportToS3": {
        "diskImageFormat": "VMDK",
        "containerFormat": "ova",
        "s3Bucket": "occamy-vm-exports-staging",
        "s3Key": "exports/export-i-0123456789abcdef0.ova"
      }
    }
  },
  "requestID": "90000000-0000-4000-8000-000010001010",
  "eventID": "90000000-0000-4000-8000-000010001011",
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

- [CreateInstanceExportTask API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateInstanceExportTask.html)
- [Logging Amazon EC2 API calls with CloudTrail](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [VM Export prerequisites](https://docs.aws.amazon.com/vm-import/latest/userguide/vmexport-prerequisites.html)
- [VM Export limitations](https://docs.aws.amazon.com/vm-import/latest/userguide/vmexport-limits.html)
- [Logging Amazon S3 API calls using AWS CloudTrail](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-cloudtrail-logging-for-s3.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
