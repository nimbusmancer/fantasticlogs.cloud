---
title: CreateFunctionUrlConfig
description: "Creates a dedicated HTTPS Function URL endpoint for an AWS Lambda function, optionally with public unauthenticated access."
tactics:
  - persistence
techniques:
  - T1546
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a dedicated HTTPS endpoint (`https://<url-id>.lambda-url.<region>.on.aws/`) that directly invokes an AWS Lambda function or alias. `authType: AWS_IAM` requires SigV4-authenticated IAM callers; `authType: NONE` disables IAM authentication at the Function URL layer (under AWS's updated Function URL authorization model, unauthenticated internet invocation requires companion resource-based policy grants for **both** `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` to `*`).

### Security Context

An adversary can attach a public `authType: NONE` Function URL to a newly deployed or backdoored Lambda function to establish an unauthenticated HTTPS persistence/C2 trigger that survives IAM user key rotation (T1546 — Event Triggered Execution). Public webhook handlers also legitimately use Function URLs, so inspect `authType`, companion `AddPermission20150331v2` resource-policy grants, and the function's code and IAM role.

### Log Source

AWS CloudTrail management event with `eventSource: lambda.amazonaws.com` and `eventName: CreateFunctionUrlConfig`. Check `errorCode`, `errorMessage`, `requestParameters.authType`, and `responseElements.functionUrl`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName`, `requestParameters.qualifier` | Target Lambda function and optional alias exposed via HTTPS. |
| `requestParameters.authType` | `NONE` (no IAM authentication) vs. `AWS_IAM`; alert closely on `NONE`. |
| `responseElements.functionUrl`, `responseElements.functionArn` | Provisioned public HTTPS endpoint URL and target function ARN. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Lambda Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied attempts from active URL endpoints. |

### What to Investigate

1. Confirm approval and check `requestParameters.authType`; verify whether companion [AddPermission20150331v2](/events/aws-addpermission20150331v2/) calls granted both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` to `Principal: "*"` (making the URL publicly callable).
2. Inspect the function's code, execution role, and recent [CreateFunction20150331](/events/aws-createfunction20150331/) or [UpdateFunctionCode20150331v2](/events/aws-updatefunctioncode20150331v2/) changes.
3. Check CloudWatch Function URL metrics (`UrlRequestCount`, `Url4xxCount`, `Url5xxCount`), `/aws/lambda/<functionName>` execution logs, and Lambda `InvokeFunctionUrl` CloudTrail data events (distinct from [Invoke](/events/aws-invoke/), disabled by default unless Lambda data-event logging is enabled, and primarily tracking IAM-authenticated `AWS_IAM` requests) for external HTTP requests hitting `responseElements.functionUrl`.
4. Correlate `UpdateFunctionUrlConfig` changes that downgrade an existing URL from `AWS_IAM` to `NONE`.

### Sample Event

**Synthetic scenario.** Draco attaches an `authType: NONE` Function URL to `audit-helper-fn` using a long-term IAM user access key. Creating the URL config with `authType: NONE` still requires matching resource-based policy grants (`lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`) before unauthenticated public invocations succeed. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:36:45Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "CreateFunctionUrlConfig",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.create-function-url-config",
  "requestParameters": {
    "functionName": "audit-helper-fn",
    "authType": "NONE"
  },
  "responseElements": {
    "functionUrl": "https://example0123456789abcdef.lambda-url.us-east-1.on.aws/",
    "functionArn": "arn:aws:lambda:us-east-1:555123456789:function:audit-helper-fn",
    "authType": "NONE",
    "creationTime": "2026-04-15T20:36:45.192412Z"
  },
  "requestID": "90000000-0000-4000-8000-000200000180",
  "eventID": "90000000-0000-4000-8000-000200000181",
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

- [CreateFunctionUrlConfig API](https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunctionUrlConfig.html)
- [Security and auth model for Lambda function URLs](https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html)
- [Monitoring Lambda function URLs](https://docs.aws.amazon.com/lambda/latest/dg/urls-monitoring.html)
- [Lambda CloudTrail logging](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
