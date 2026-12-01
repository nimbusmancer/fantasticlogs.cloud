---
title: DeleteDeliveryChannel
description: Deletes an AWS Config delivery channel after customer-managed recording is stopped.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - Config
tags: ["AWS", "Config"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes the named AWS Config delivery channel (controlling S3 snapshot/history delivery and SNS notifications). Customer-managed recording must be stopped first or AWS returns `LastDeliveryChannelDeleteFailedException`.

### Security Context

Unauthorized deletion severs AWS Config evidence forwarding (`T1685.002`), though it does not delete the destination S3 bucket, SNS topic, or previously delivered snapshots. Approved sink migration uses the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: config.amazonaws.com` and `eventName: DeleteDeliveryChannel`. Search regional Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.deliveryChannelName` | Deleted channel name; recover prior S3/SNS targets from IaC. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check `LastDeliveryChannelDeleteFailedException` or `AccessDenied` (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm authorization and outcome (including running-recorder failures).
2. Correlate with [StopConfigurationRecorder](/events/aws-stopconfigurationrecorder/) and [DeleteConfigurationRecorder](/events/aws-deleteconfigurationrecorder/).
3. Preserve previously delivered snapshots in the destination S3 bucket and verify replacement delivery after remediation.

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) deletes the `default` Config delivery channel in `us-east-1` after recording was stopped. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:44:21Z",
  "eventSource": "config.amazonaws.com",
  "eventName": "DeleteDeliveryChannel",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/configservice.delete-delivery-channel",
  "requestParameters": {
    "deliveryChannelName": "default"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011011010",
  "eventID": "90000000-0000-4000-8000-000011011011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "config.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteDeliveryChannel API](https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteDeliveryChannel.html)
- [Delivery channel behavior](https://docs.aws.amazon.com/config/latest/developerguide/manage-delivery-channel.html)
- [CloudTrail logging](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
