---
title: DeleteConfigurationRecorder
description: Deletes a customer-managed AWS Config recorder in one Region.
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

Deletes the named customer-managed AWS Config recorder in one Region. It does not delete service-linked recorders or previously recorded configuration history (which remains retrievable via `GetResourceConfigHistory`).

### Security Context

Unauthorized recorder deletion blinds ongoing AWS Config change tracking and compliance rules (`T1685.002`), while approved retirement uses the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: config.amazonaws.com` and `eventName: DeleteConfigurationRecorder`. Deleting a Config recorder does not affect CloudTrail.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Affected Region, account, and correlation identifiers. |
| `requestParameters.configurationRecorderName` | Deleted recorder name; recover its prior resource coverage from IaC. |
| `eventTime`, `sourceIPAddress`, `userAgent` | Correlate with approved maintenance and adjacent activity. |
| `errorCode`, `errorMessage` | Check rejection (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm authorization and inspect error fields before treating deletion as successful.
2. Recover prior resource coverage from IaC and check separately for remaining service-linked recorders.
3. Correlate with [StopConfigurationRecorder](/events/aws-stopconfigurationrecorder/), [DeleteDeliveryChannel](/events/aws-deletedeliverychannel/), and [StopLogging](/events/aws-stoplogging/).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) deletes the `default` customer-managed Config recorder in `us-east-1`. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:43:02Z",
  "eventSource": "config.amazonaws.com",
  "eventName": "DeleteConfigurationRecorder",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/configservice.delete-configuration-recorder",
  "requestParameters": {
    "configurationRecorderName": "default"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011010100",
  "eventID": "90000000-0000-4000-8000-000011010101",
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

- [DeleteConfigurationRecorder API](https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteConfigurationRecorder.html)
- [Config API logging with CloudTrail](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
