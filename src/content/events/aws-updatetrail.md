---
title: UpdateTrail
description: Changes a CloudTrail trail configuration, including delivery destinations, regional scope, and log-file validation.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`UpdateTrail` changes settings on an existing CloudTrail trail, such as its S3 destination bucket, SNS/CloudWatch Logs delivery integration, regional scope (`isMultiRegionTrail`), global-service event inclusion (`includeGlobalServiceEvents`), or log-file integrity validation (`enableLogFileValidation`). It does not require stopping logging first, and the call must target the trail's home Region.

### Security Context

The operation can strengthen collection or weaken it. Compare the requested changes with the approved configuration before assigning intent.

**Legitimate uses:** migrating a log destination, enabling broader coverage, or updating delivery integration settings during an approved deployment. Confirm that expected records still reach alerting and SIEM systems.

**Mapping rationale:** deliberately reducing regional/global audit scope, redirecting logs, or disabling digest validation fits [Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) (T1685.002). A configuration change does not itself demonstrate that previously stored logs were altered.

### Log Source

Search CloudTrail write management events for `eventSource: cloudtrail.amazonaws.com` and `eventName: UpdateTrail`. Review the full request and returned settings; absence of a field in `requestParameters` means it was not modified in this call, not that it was disabled.

**Collection boundary:** setting `isMultiRegionTrail: false` narrows this trail to its home Region, and `includeGlobalServiceEvents: false` blinds the trail to IAM, STS, Organizations, and Account Management global events; neither disables independent trails or 90-day Event history. Disabling `enableLogFileValidation` stops digest creation for that interval and breaks the digest chain without halting log delivery itself; re-enabling validation does not retroactively generate missing digests.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.name` | Resolve the affected trail and recover its prior configuration. |
| `requestParameters.isMultiRegionTrail`, `requestParameters.includeGlobalServiceEvents` | Identify reductions in regional or global-service (IAM/STS/Organizations) log coverage. |
| `requestParameters.enableLogFileValidation` | Identify changes in cryptographic digest-chain generation. |
| `requestParameters.s3BucketName` | Compare requested S3/CloudWatch/SNS destinations and roles with the approved setup. |
| `responseElements` | Resulting trail settings returned by CloudTrail (`logFileValidationEnabled`, `isMultiRegionTrail`, `s3BucketName`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Attribute the change and compare with approved administration. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, trail home Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected updates from applied configuration changes. |

### What to Investigate

1. Compare the request and outcome with a prior configuration snapshot. Confirm current settings separately (`GetTrail`), because a later update may have superseded this one.
2. Trace the caller and validate the change owner. Identify which collection, destination, or validation capability actually changed.
3. Check destination bucket permissions and SIEM delivery health; a valid-looking bucket or CloudWatch role change can still break downstream alerting.
4. Correlate [PutEventSelectors](/events/aws-puteventselectors/), [StopLogging](/events/aws-stoplogging/), and [DeleteTrail](/events/aws-deletetrail/). Document affected Regions and validation gaps while preserving previously delivered evidence.

### Sample Event

**Synthetic scenario.** Draco sets `isMultiRegionTrail: false` and `enableLogFileValidation: false` on `fantasticlogs-prod-trail` in `us-east-1` using a long-term IAM user access key. The scenario assumes both settings were previously enabled; the request alone does not prove prior state or disable independent trails. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T22:00:18Z",
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "UpdateTrail",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudtrail.update-trail",
  "requestParameters": {
    "name": "arn:aws:cloudtrail:us-east-1:555123456789:trail/fantasticlogs-prod-trail",
    "isMultiRegionTrail": false,
    "enableLogFileValidation": false
  },
  "responseElements": {
    "name": "fantasticlogs-prod-trail",
    "s3BucketName": "fantasticlogs-cloudtrail",
    "includeGlobalServiceEvents": true,
    "isMultiRegionTrail": false,
    "trailARN": "arn:aws:cloudtrail:us-east-1:555123456789:trail/fantasticlogs-prod-trail",
    "logFileValidationEnabled": false,
    "isOrganizationTrail": false
  },
  "requestID": "90000000-0000-4000-8000-000111010010",
  "eventID": "90000000-0000-4000-8000-000111010011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [UpdateTrail API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_UpdateTrail.html)
- [CloudTrail log file integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
