---
title: DeleteConfigRule
description: Deletes an AWS Config rule and its evaluation results.
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - Config
tags: ["AWS", "Config"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes the named AWS Config rule and its evaluation results in the account and Region. Deletion is asynchronous (`DELETING` before completion) and does not stop the configuration recorder or erase resource configuration history.

### Security Context

Unauthorized rule deletion can blind compliance checks and automated remediation (`T1685`), while routine rule replacement uses the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: config.amazonaws.com` and `eventName: DeleteConfigRule`. Search regional Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.configRuleName` | Deleted AWS Config rule name; recover its prior definition and remediation targets. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check `ResourceInUseException` or `AccessDenied` (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm approval and inspect errors (including `ResourceInUseException` when an active remediation blocks deletion).
2. Recover the prior rule scope, parameters, and remediation actions from IaC, deployment state, or earlier CloudTrail `PutConfigRule` / `PutRemediationConfigurations` events (AWS Config resource history does not track `AWS::Config::ConfigRule` or `AWS::Config::RemediationConfiguration` definitions).
3. Correlate with [DeleteConfigurationRecorder](/events/aws-deleteconfigurationrecorder/) and [StopConfigurationRecorder](/events/aws-stopconfigurationrecorder/).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) deletes `s3-bucket-public-read-prohibited` in `us-east-1`. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:41:18Z",
  "eventSource": "config.amazonaws.com",
  "eventName": "DeleteConfigRule",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/configservice.delete-config-rule",
  "requestParameters": {
    "configRuleName": "s3-bucket-public-read-prohibited"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011010010",
  "eventID": "90000000-0000-4000-8000-000011010011",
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

- [DeleteConfigRule API](https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteConfigRule.html)
- [CloudTrail logging](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
