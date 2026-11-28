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
reviewNote: "Documentation reviewed: September 29, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Deletes the named alarms. Incorrect names do not prevent correctly named alarms in the same request from being deleted. Other syntax errors can prevent all deletion; verify each requested alarm with DescribeAlarms.

### Security Context

Unauthorized alarm deletion can remove notifications or automated responses. Approved resource retirement and alarm replacement also use this API. Alarm names alone do not establish their metrics, actions, or security purpose; deletion does not itself erase the underlying logs or metrics.

The T1685 mapping applies to deliberate defensive impairment; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: monitoring.amazonaws.com` and `eventName: DeleteAlarms`. Search regional Event history or your retained management-event collection; collection scope and retention determine the available evidence.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.alarmNames` | Requested alarms; recover their definitions to assess impact. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId` | Scope the affected environment. |
| `errorCode`, `errorMessage` | Check rejection before inferring a completed change; null responseElements alone is not proof of success. |

### What to Investigate

1. Confirm approval and inspect errors, then verify deletion per alarm rather than treating the batch as all-or-nothing.
2. Recover metric or composite definitions, action targets, and dependencies from retained configuration.
3. Check overlapping alarms and downstream workflows to identify the actual response gap.
4. Correlate with [DeleteLogGroup](/events/aws-deleteloggroup/) and verify replacement alarms and their actions after restoration.

### Sample Event

**Synthetic impairment scenario.** Draco requests deletion of three alarms in account 555123456789. Their names are fictional labels, not proof that they monitor another account or detect the behaviors claimed by those labels. No top-level error is shown. Exact CloudTrail serialization and optional fields have not been validated by capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T19:02:11Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:33:21Z",
  "eventSource": "monitoring.amazonaws.com",
  "eventName": "DeleteAlarms",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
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
