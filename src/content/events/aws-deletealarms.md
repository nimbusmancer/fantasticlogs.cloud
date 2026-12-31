---
title: DeleteAlarms
description: Deletes specified CloudWatch alarms in an account and Region.
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - CloudWatch
tags: ["AWS", "CloudWatch"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes the named CloudWatch alarms in an account and Region. Nonexistent alarm names in a batch do not block valid alarm names from being deleted; verify each alarm with `DescribeAlarms`.

### Security Context

Unauthorized alarm deletion removes alerting and automated remediation triggers (`T1685`), though it does not delete underlying CloudWatch metrics or CloudWatch Logs. Routine infrastructure decommissioning uses the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: monitoring.amazonaws.com` and `eventName: DeleteAlarms`. Search regional Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.alarmNames` | Alarm names requested for deletion; recover prior definitions from IaC or AWS Config. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish failed requests from completed deletions (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm approval and inspect errors, then verify deletion per alarm rather than treating the batch as all-or-nothing.
2. Recover deleted alarm thresholds, metrics, and SNS/EventBridge action targets from IaC or AWS Config history (`AWS::CloudWatch::Alarm`); inspect underlying CloudWatch Logs metric filters live via `logs:DescribeMetricFilters` (`DeleteAlarms` does not delete metric filters, and `AWS::Logs::MetricFilter` is not tracked by AWS Config).
3. Check for overlapping alerts and identify the actual detection gap.
4. Correlate with [DeleteLogGroup](/events/aws-deleteloggroup/) and [StopLogging](/events/aws-stoplogging/).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) requests deletion of three alarms in `us-east-1`. Their underlying metric definitions are not embedded in this record. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:33:21Z",
  "eventSource": "monitoring.amazonaws.com",
  "eventName": "DeleteAlarms",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudwatch.delete-alarms",
  "requestParameters": {
    "alarmNames": [
      "phoenix-root-login-detected",
      "phoenix-iam-policy-change",
      "phoenix-console-mfa-failure-spike"
    ]
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011001100",
  "eventID": "90000000-0000-4000-8000-000011001101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "monitoring.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteAlarms API](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DeleteAlarms.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
