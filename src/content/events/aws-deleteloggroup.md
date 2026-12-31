---
title: DeleteLogGroup
description: Deletes a CloudWatch Logs group and permanently removes its stored log events.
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

Deletes the specified CloudWatch Logs group and permanently removes all stored log events and metric filters attached to it. Independently exported or S3-delivered copies remain separate.

### Security Context

Unauthorized deletion destroys log evidence and breaks CloudWatch metric-filter alerting (`T1685.002`), while workload retirement uses the same API. For a CloudTrail log group, deletion does not stop the trail or delete S3 log objects.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: logs.amazonaws.com` and `eventName: DeleteLogGroup`. Search regional Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.logGroupName` | Deleted log group name; identify its producers, metric filters, and subscriptions. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and client context. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Affected Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check rejection (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm authorization and inspect errors; verify whether the group was subsequently recreated (recreation does not restore deleted history).
2. Recover prior log group settings, metric filters, subscription filters, and log producers from IaC, deployment state, or earlier CloudTrail `PutMetricFilter` / `PutSubscriptionFilter` events (AWS Config does not record `AWS::Logs::LogGroup`, `AWS::Logs::MetricFilter`, or `AWS::Logs::SubscriptionFilter`).
3. Preserve independent copies (such as CloudTrail S3 buckets) and correlate with [DeleteLogStream](/events/aws-deletelogstream/), [DeleteTrail](/events/aws-deletetrail/), and [DeleteAlarms](/events/aws-deletealarms/).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) deletes `fantasticlogs-cloudtrail-management` in `us-east-1`. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:21:33Z",
  "eventSource": "logs.amazonaws.com",
  "eventName": "DeleteLogGroup",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/logs.delete-log-group",
  "requestParameters": {
    "logGroupName": "fantasticlogs-cloudtrail-management"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011100110",
  "eventID": "90000000-0000-4000-8000-000011100111",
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

- [DeleteLogGroup API](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogGroup.html)
- [CloudTrail delivery to CloudWatch Logs](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
