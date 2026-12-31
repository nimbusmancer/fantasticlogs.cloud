---
title: UpdateFunctionConfiguration20150331v2
description: "Updates a Lambda function's unpublished configuration, including execution role, layers, or environment."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
  - T1546
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Changes AWS Lambda function configuration such as execution `role`, `layers`, runtime settings, VPC configuration, and `environment`. Updates apply to the unpublished `$LATEST` version; existing published versions retain their prior configuration. AWS omits `environment` variable maps from CloudTrail request and response records to avoid exposing secrets, so this event cannot reveal environment values.

### Security Context

An unauthorized execution-role change (`requestParameters.role`) can manipulate cloud role permissions (`T1098.003`), while attaching a malicious external Lambda layer (`requestParameters.layers`) or altering runtime settings backdoors event-triggered serverless workloads (`T1546`). Changing `role` requires `iam:PassRole` on the new role and compatible Lambda trust; effective access remains bounded by the role's policies. Attaching a layer does not prove its code ran until the updated function version is invoked.

### Log Source

CloudTrail management event with `eventSource: lambda.amazonaws.com` and `eventName: UpdateFunctionConfiguration20150331v2`. The `20150331v2` dated API suffix appears in CloudTrail `eventName`, whereas AWS API docs use `UpdateFunctionConfiguration`. Inspect `errorCode`, `errorMessage`, and final `lastUpdateStatus`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName`, `requestParameters.role` | Target Lambda function and requested execution role (`iam:PassRole` required). |
| `requestParameters.layers`, `responseElements.layers` | Requested Lambda layer ARNs (watch for external AWS account IDs in layer ARNs). |
| `responseElements.lastUpdateStatus`, `responseElements.revisionId` | Configuration update state (`InProgress`) and revision correlation ID. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and CI/CD vs. manual CLI context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Lambda Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` (including `iam:PassRole` failures) from accepted updates. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target function, and timing with approved deployment workflows.
2. Compare the previous and newly assigned execution `role` (remember `iam:PassRole` is evaluated inline during `UpdateFunctionConfiguration20150331v2` and never generates a separate CloudTrail `eventName: PassRole` record—see [PassRole](/events/aws-passrole/)) and inspect all `layers` ARNs for untrusted external accounts.
3. Inspect accessible layer artifacts (`GetLayerVersion`) and function configuration via `GetFunctionConfiguration` without copying secrets from environment variables into tickets.
4. Correlate nearby [UpdateFunctionCode20150331v2](/events/aws-updatefunctioncode20150331v2/), [Invoke](/events/aws-invoke/), and subsequent CloudTrail calls made by the newly assigned execution role.

### Sample Event

**Synthetic scenario.** Draco updates `occamy-log-processor` to use `GraphornAdminRole` and attaches an external-account layer (`555666661337`), using a long-term IAM user access key. Environment fields are omitted as in real CloudTrail, and the update status is `InProgress`. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:45:31Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "UpdateFunctionConfiguration20150331v2",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.update-function-configuration",
  "requestParameters": {
    "functionName": "occamy-log-processor",
    "role": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "layers": [
      "arn:aws:lambda:us-east-1:555666661337:layer:adversary-implant:1"
    ]
  },
  "responseElements": {
    "functionName": "occamy-log-processor",
    "functionArn": "arn:aws:lambda:us-east-1:555123456789:function:occamy-log-processor",
    "runtime": "python3.11",
    "role": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "handler": "handler.lambda_handler",
    "codeSize": 4827193,
    "timeout": 60,
    "memorySize": 512,
    "lastModified": "2026-04-15T21:45:31.108+0000",
    "version": "$LATEST",
    "layers": [
      {
        "arn": "arn:aws:lambda:us-east-1:555666661337:layer:adversary-implant:1",
        "codeSize": 18271
      }
    ],
    "revisionId": "90000000-0000-4000-8000-000111001199",
    "state": "Active",
    "lastUpdateStatus": "InProgress"
  },
  "requestID": "90000000-0000-4000-8000-000111001100",
  "eventID": "90000000-0000-4000-8000-000111001101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "lambda.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [UpdateFunctionConfiguration API](https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionConfiguration.html)
- [Lambda CloudTrail logging](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
