---
title: StopConfigurationRecorder
description: Stops the named customer-managed AWS Config recorder from recording its configured resource types.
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

`StopConfigurationRecorder` stops a named **customer-managed** AWS Config recorder. Its configured resource types determine the affected scope. This API does not stop service-linked configuration recorders; those continue recording.

### Security Context

An unexpected stop can interrupt configuration evidence used to investigate drift and assess resource changes. Do not infer that every security service, all regional recording, or every compliance evaluation stopped.

**Legitimate uses:** an approved maintenance window or retirement of a customer-managed recorder. Confirm the owner, expected duration, and any alternative recording path.

**Mapping rationale:** deliberately interrupting cloud configuration audit recording supports [Disable or Modify Cloud Logs](https://attack.mitre.org/techniques/T1685/002/) (`T1685.002`). The mapping depends on malicious use, not simply the occurrence of an administrative API call.

### Log Source

Search CloudTrail management events for `eventSource: config.amazonaws.com` and `eventName: StopConfigurationRecorder`. Retain write management events for ongoing investigation; stopping Config recording does not itself stop CloudTrail API logging.

**Collection boundary:** a request names a recorder, not a complete list of affected resources. Recover its recording configuration and inspect other recorders separately.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.configurationRecorderName` | Resolve the customer-managed recorder and its configured resource scope. |
| `userIdentity` | Attribute the caller and session context where available. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Establish the account, Region, investigation interval, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Compare the origin and client with expected administration. |
| `errorCode`, `errorMessage` | Identify rejected attempts; a `null` response does not independently prove a stop succeeded. |

### What to Investigate

1. Establish the request outcome and check `DescribeConfigurationRecorderStatus`, including `recording` and available stop/start timestamps. A current snapshot does not prove continuous state throughout the incident.
2. Recover the recorder's selected resource types and compare them with resources changed during the suspected gap. Check service-linked recorders and other evidence sources separately.
3. Validate the change against maintenance records, then trace the caller's preceding [AssumeRole](/events/aws-assumerole/) activity where applicable.
4. Look for a later `StartConfigurationRecorder` call, [DeleteConfigurationRecorder](/events/aws-deleteconfigurationrecorder/), or [DeleteDeliveryChannel](/events/aws-deletedeliverychannel/). Verify resumed recording and document what evidence was unavailable during the interval.

### Sample Event

**Synthetic scenario.** Draco stops the customer-managed AWS Config recorder `default` in `us-east-1` using a long-term IAM user access key. The sample contains no error fields, but the affected resource types and stop duration require additional evidence. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:02:14Z",
  "eventSource": "config.amazonaws.com",
  "eventName": "StopConfigurationRecorder",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/configservice.stop-configuration-recorder",
  "requestParameters": {
    "configurationRecorderName": "default"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110111000",
  "eventID": "90000000-0000-4000-8000-000110111001",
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

- [StopConfigurationRecorder API](https://docs.aws.amazon.com/config/latest/APIReference/API_StopConfigurationRecorder.html)
- [DescribeConfigurationRecorderStatus API](https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorderStatus.html)
- [AWS Config CloudTrail logging](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
