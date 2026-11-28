---
title: DeleteFlowLogs
description: Deletes selected VPC Flow Log configurations without deleting their previously delivered log data.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; EC2 Query-style wrapper nesting awaits lab capture."
---

### Event

`DeleteFlowLogs` deletes one or more VPC Flow Log configurations without deleting previously delivered log data in S3 or CloudWatch Logs. Inspect `responseElements` for partial (`unsuccessful`) failures, and separate `DryRunOperation` checks from actual deletions.

### Security Context

Unauthorized flow-log deletion reduces network traffic visibility (`T1685.002`), while resource retirement or format changes use the same API. Note that VPC Flow Logs already exclude IMDS (`169.254.169.254`) traffic and take several minutes to stop after deletion.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: DeleteFlowLogs`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.DeleteFlowLogsRequest` | Requested `fl-*` flow-log IDs (verify exact EC2 wrapper nesting in captured records). |
| `responseElements.DeleteFlowLogsResponse` | Inspect `unsuccessful` items to confirm each requested ID succeeded. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and credential/session context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Separate denied or dry-run requests from completed deletions. |

### What to Investigate

1. Resolve each deleted `fl-*` ID to its VPC, subnet, or ENI scope and S3/CloudWatch destination via IaC or AWS Config.
2. Check `unsuccessful` items and verify whether a replacement flow log was created.
3. Preserve existing destination logs and correlate with [StopLogging](/events/aws-stoplogging/), [UpdateTrail](/events/aws-updatetrail/), or [DeleteLogGroup](/events/aws-deleteloggroup/).

### Sample Event

**Synthetic scenario — removed network collection.** An IAM user (`draco`) deletes `fl-0123456789abcdef0`. This sample retains the EC2 Query-style `DeleteFlowLogsRequest` / `DeleteFlowLogsResponse` wrapper; exact `FlowLogId` / `unsuccessful` serialization remains unverified against a lab capture.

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
  "eventTime": "2026-04-15T19:09:51Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteFlowLogs",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.delete-flow-logs",
  "requestParameters": {
    "DeleteFlowLogsRequest": {
      "FlowLogId": {
        "tag": 1,
        "content": "fl-0123456789abcdef0"
      }
    }
  },
  "responseElements": {
    "DeleteFlowLogsResponse": {
      "xmlns": "http://ec2.amazonaws.com/doc/2016-11-15/",
      "unsuccessful": ""
    }
  },
  "requestID": "90000000-0000-4000-8000-000011100010",
  "eventID": "90000000-0000-4000-8000-000011100011",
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

- [DeleteFlowLogs API and partial failures](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteFlowLogs.html)
- [Deleting flow logs and retained destination data](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-flow-logs.html)
- [Flow-log limitations and traffic exclusions](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/)
