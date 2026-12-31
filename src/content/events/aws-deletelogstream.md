---
title: DeleteLogStream
description: Deletes a CloudWatch Logs stream and permanently removes its stored events.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - CloudWatchLogs
tags: ["AWS", "CloudWatchLogs"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes a single CloudWatch Logs stream and permanently removes its stored events without deleting the parent log group or sibling streams.

### Security Context

Unauthorized stream deletion can surgically erase logs from a specific host, Lambda invocation, or time window (`T1685.002`). Native CloudWatch Logs retention policies (`PutRetentionPolicy`) expire log events internally without deleting empty log streams and do **not** emit `DeleteLogStream` API calls in CloudTrail—only customer-managed cleanup scripts or scheduled Lambda functions explicitly calling `logs:DeleteLogStream` produce benign events.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: logs.amazonaws.com` and `eventName: DeleteLogStream`. Search regional Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.logGroupName`, `requestParameters.logStreamName` | Parent log group and deleted stream name. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and client context. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Affected Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check rejection (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm authorization and inspect errors; verify whether the stream was later recreated (recreation does not restore deleted events).
2. Identify the producer and missing time interval from sibling streams or independent S3/SIEM copies.
3. Correlate with [DeleteLogGroup](/events/aws-deleteloggroup/) and [StopLogging](/events/aws-stoplogging/).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) deletes a single stream in `fantasticlogs-cloudtrail-management`. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:18:12Z",
  "eventSource": "logs.amazonaws.com",
  "eventName": "DeleteLogStream",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/logs.delete-log-stream",
  "requestParameters": {
    "logGroupName": "fantasticlogs-cloudtrail-management",
    "logStreamName": "555123456789_CloudTrail_us-east-1_20260415"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011101010",
  "eventID": "90000000-0000-4000-8000-000011101011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "logs.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteLogStream API](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogStream.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
