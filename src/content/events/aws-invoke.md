---
title: Invoke
description: "Requests synchronous, asynchronous, or dry-run Lambda invocation."
tactics:
  - execution
techniques:
  - T1648
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`RequestResponse` waits for a synchronous result; `Event` queues an asynchronous invocation; `DryRun` checks parameters and authorization without running the function. API acceptance does not establish function success. Asynchronous processing can retry and produce duplicate execution.

### Security Context

Unauthorized invocation of an existing function can support Serverless Execution (T1648). The function's deployed code determines how input is handled; an invocation payload does not inherently provide arbitrary code execution unless the function itself has been modified or accepts unsafe input.

### Log Source

CloudTrail data event with `eventSource: lambda.amazonaws.com` and `eventName: Invoke`. Lambda data-event collection must be configured for the relevant functions in a trail or CloudTrail Lake event data store; these events are not included in Event history or default management-event collection. Inspect `errorCode`, `errorMessage`, and CloudWatch function logs; `responseElements: null` is normal for Lambda data events and does not establish success or failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName`, `requestParameters.qualifier`, `additionalEventData.functionVersion` | Invoked Lambda function, requested version or alias (`$LATEST` vs. published version), and the resolved qualified function version ARN recorded by CloudTrail in `additionalEventData.functionVersion`. |
| `requestParameters.invocationType` | Distinguish synchronous (`RequestResponse`), queued (`Event`), and permission-check (`DryRun`) calls. |
| `resources` | Resolved Lambda function ARN and owner account. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Lambda Region, account, and correlation identifiers (correlate `requestID` with CloudWatch Logs). |
| `errorCode`, `errorMessage` | Distinguish denied or throttled requests from accepted invocations. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target function, and timing with the approved workflow.
2. Check `additionalEventData.functionVersion` to confirm the resolved function version actually invoked and inspect recent [UpdateFunctionCode20150331v2](/events/aws-updatefunctioncode20150331v2/) or [UpdateFunctionConfiguration20150331v2](/events/aws-updatefunctionconfiguration20150331v2/) changes.
3. Inspect CloudWatch Logs and metrics using `requestID`; `responseElements: null` does not expose function return payloads or runtime errors.
4. Correlate IAM activity performed by the function's execution role during the invocation window.

### Sample Event

**Synthetic scenario.** Draco makes a synchronous `Invoke` call targeting `$LATEST` of `phoenix-restore-handler` using a long-term IAM user access key. No function payload, return output, or runtime success is shown. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T22:09:48Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "Invoke",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.invoke",
  "requestParameters": {
    "functionName": "arn:aws:lambda:us-east-1:555123456789:function:phoenix-restore-handler",
    "invocationType": "RequestResponse",
    "qualifier": "$LATEST"
  },
  "responseElements": null,
  "additionalEventData": {
    "functionVersion": "arn:aws:lambda:us-east-1:555123456789:function:phoenix-restore-handler:$LATEST"
  },
  "requestID": "90000000-0000-4000-8000-000101001100",
  "eventID": "90000000-0000-4000-8000-000101001101",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::Lambda::Function",
      "ARN": "arn:aws:lambda:us-east-1:555123456789:function:phoenix-restore-handler"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "lambda.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Invoke API](https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html)
- [Lambda CloudTrail logging](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
