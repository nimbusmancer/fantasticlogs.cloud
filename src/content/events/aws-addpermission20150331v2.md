---
title: AddPermission20150331v2
description: "Adds a statement to a Lambda resource-based policy."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Adds a statement to a Lambda function, version, or alias resource-based policy; it does not replace the entire policy. The `action` parameter determines the permission granted (most commonly `lambda:InvokeFunction`). Lambda does not support adding a resource policy to the `$LATEST` version qualifier.

### Security Context

Unauthorized resource-policy grants can expose a Lambda function to cross-account, cross-service, or public (`*`) invocation to maintain access or invoke privileged logic (`T1098.003`). Granting invoke permission does not allow uploading function code or directly retrieving the function's execution-role credentials; cross-account callers must also be authorized in their own account. Service principals should be constrained with `sourceArn` and/or `sourceAccount` conditions to prevent confused-deputy abuse.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: lambda.amazonaws.com` and `eventName: AddPermission20150331v2`. The dated `20150331v2` suffix is part of the actual CloudTrail event name even though the API reference documents `AddPermission`. Check `errorCode` and `errorMessage` before assuming success; a missing or null `responseElements` field alone does not prove failure or success.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName`, `requestParameters.qualifier` | Target function and optional version or alias scope. |
| `requestParameters.statementId`, `requestParameters.action` | Unique statement ID and granted Lambda action. |
| `requestParameters.principal`, `requestParameters.sourceArn`, `requestParameters.sourceAccount` | Granted account, service, or `*` principal and confused-deputy source restrictions. |
| `responseElements.statement` | JSON-serialized policy statement actually written by Lambda on success. |
| `userIdentity`, `eventTime`, `awsRegion`, `eventID`, `requestID` | Caller/session context, timeline, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from applied policy changes. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target function, and timing with an approved deployment or trigger change.
2. Parse `responseElements.statement`, compare prior and resulting function policies via `GetPolicy`, and resolve the granted principal.
3. Flag wildcard (`*`) principals, unexpected external AWS account IDs, or service principals missing `sourceArn`/`sourceAccount` constraints.
4. Correlate subsequent [Invoke](/events/aws-invoke/) activity and function execution logs; a policy change is not an invocation record.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) grants external account `555666661337` permission to call `lambda:InvokeFunction` on `occamy-log-processor`. The record does not show which external identities can exercise the grant or any actual invocation. Exact CloudTrail field presence and `responseElements.statement` escaping have not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:42:11Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "AddPermission20150331v2",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.add-permission",
  "requestParameters": {
    "functionName": "occamy-log-processor",
    "statementId": "occamy-cross-account-trigger",
    "action": "lambda:InvokeFunction",
    "principal": "555666661337"
  },
  "responseElements": {
    "statement": "{\"Sid\":\"occamy-cross-account-trigger\",\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::555666661337:root\"},\"Action\":\"lambda:InvokeFunction\",\"Resource\":\"arn:aws:lambda:us-east-1:555123456789:function:occamy-log-processor\"}"
  },
  "requestID": "90000000-0000-4000-8000-000001100100",
  "eventID": "90000000-0000-4000-8000-000001100101",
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

- [Operation documentation](https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html)
- [Related AWS guidance](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
