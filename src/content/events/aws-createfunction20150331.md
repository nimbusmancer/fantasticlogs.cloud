---
title: CreateFunction20150331
description: "Creates a new AWS Lambda function with a deployment package or container image and an IAM execution role."
tactics:
  - execution
  - privilege-escalation
  - persistence
techniques:
  - T1648
  - T1548.005
  - T1546
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a new AWS Lambda function using a ZIP deployment package (inline `zipFile` or S3 object) or ECR container image and assigns an IAM execution `role` (which triggers an `iam:PassRole` authorization check). AWS CloudTrail omits raw `zipFile` bytes and `environment` variables from the logged event to avoid exposing inline code or secrets.

### Security Context

`lambda:CreateFunction` paired with `iam:PassRole` and `lambda:InvokeFunction` (or an EventBridge/API/Function URL trigger) is one of the classic AWS privilege-escalation, serverless execution, and persistence paths (`T1548.005`, `T1648`, `T1546` — matching GCP `FunctionService.CreateFunction` and Azure `Microsoft.Logic/workflows/write`). Normal CI/CD and Infrastructure-as-Code pipelines create Lambda functions routinely, so alert on manual CLI/console creation, unexpected callers passing high-privilege roles, external Lambda layers, or immediate invocation/public URL exposure.

### Log Source

AWS CloudTrail management event with `eventSource: lambda.amazonaws.com` and `eventName: CreateFunction20150331`. Note the `20150331` API date suffix in CloudTrail `eventName` (the AWS API Reference documents the undated `CreateFunction` name). Inspect `errorCode`, `errorMessage`, and `responseElements.state`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName`, `requestParameters.runtime`, `requestParameters.handler` | Newly created function name, runtime, and entry point. |
| `requestParameters.role` | IAM execution role passed to Lambda (correlate `iam:PassRole` privilege escalation). |
| `requestParameters.code`, `requestParameters.layers` | S3/ECR deployment artifact metadata and attached Lambda layers (inline `zipFile` bytes are omitted). |
| `responseElements.functionArn`, `responseElements.codeSha256`, `responseElements.state` | Created function ARN, deployment package hash, and provisioning state. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish CI/CD deploy roles from interactive CLI users. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Lambda Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` (`iam:PassRole` denial) from created functions. |

### What to Investigate

1. Confirm approval and inspect `requestParameters.role` permissions and trust policy (remember `iam:PassRole` is evaluated inline during `CreateFunction20150331` and never generates a separate CloudTrail `eventName: PassRole` record—see [PassRole](/events/aws-passrole/)).
2. Download and inspect the deployed code (`GetFunction`) and check `layers` for external AWS accounts.
3. Correlate immediate follow-on triggers or invocations: [Invoke](/events/aws-invoke/), [CreateFunctionUrlConfig](/events/aws-createfunctionurlconfig/), [AddPermission20150331v2](/events/aws-addpermission20150331v2/), [PutRule](/events/aws-putrule/), and [PutTargets](/events/aws-puttargets/).
4. Review CloudWatch Logs (`/aws/lambda/<functionName>`) and CloudTrail API calls executed by the function's `AssumedRole`.

### Sample Event

**Synthetic scenario.** Draco creates a Python Lambda function `audit-helper-fn` assigned `GraphornAdminRole` using a long-term IAM user access key. Inline `zipFile` bytes and `environment` variables are omitted as in real CloudTrail. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:36:12Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "CreateFunction20150331",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.create-function",
  "requestParameters": {
    "functionName": "audit-helper-fn",
    "runtime": "python3.11",
    "role": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "handler": "index.lambda_handler",
    "code": {},
    "publish": true
  },
  "responseElements": {
    "functionName": "audit-helper-fn",
    "functionArn": "arn:aws:lambda:us-east-1:555123456789:function:audit-helper-fn",
    "runtime": "python3.11",
    "role": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "handler": "index.lambda_handler",
    "codeSize": 1482,
    "timeout": 3,
    "memorySize": 128,
    "lastModified": "2026-04-15T20:36:12.401+0000",
    "codeSha256": "syntheticSha256HashPlaceholder0123456789abcd=",
    "version": "1",
    "state": "Active"
  },
  "requestID": "90000000-0000-4000-8000-000200000170",
  "eventID": "90000000-0000-4000-8000-000200000171",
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

- [CreateFunction API](https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunction.html)
- [Lambda CloudTrail logging](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
