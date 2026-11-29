---
title: GetFunction20150331v2
description: "Retrieves a Lambda function's configuration, plaintext environment variables, and a pre-signed code download URL."
tactics:
  - credential-access
  - collection
techniques:
  - T1552
  - T1530
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns full metadata for a Lambda function — including its plaintext `Environment.Variables` map (decrypted via KMS if a customer-managed key is configured) and a 10-minute pre-signed S3 URL (`Code.Location`) allowing direct download of the function's deployment ZIP package.

### Security Context

Because teams frequently store API tokens, webhook secrets, and database connection strings in Lambda environment variables or deployment bundles, adversaries routinely iterate `ListFunctions` followed by `GetFunction` across every function in an account to harvest credentials (T1552) and steal proprietary source code (T1530). Deployment tools (Terraform, CloudFormation, Serverless Framework) and console views also invoke `GetFunction`, so alert on bursts across many functions by unexpected callers or external IPs.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: lambda.amazonaws.com` and `eventName: GetFunction20150331v2`. Note the `20150331v2` API suffix in CloudTrail (versus undated `GetFunction` in AWS API docs). Write-only CloudTrail trails do not capture read-only events; ensure Read or All management events are enabled. CloudTrail omits returned environment variables and pre-signed URLs (`responseElements: null`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName`, `requestParameters.qualifier` | Target Lambda function and optional version/alias queried. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish Terraform/CI pipelines from ad-hoc CLI harvesting loops. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Lambda Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` probes from successful downloads/reads. |

### What to Investigate

1. Check whether `ListFunctions20150331` preceded a rapid burst of `GetFunction20150331v2` calls across multiple functions or Regions.
2. Inspect the targeted function's actual environment variables and source package (through authorized access) to determine which credentials or intellectual property were exposed.
3. Correlate KMS `Decrypt` logs (if a customer-managed KMS key encrypts the function's environment variables) and downstream service authentication logs for exposed secrets.
4. Check for subsequent [UpdateFunctionCode20150331v2](/events/aws-updatefunctioncode20150331v2/) or [UpdateFunctionConfiguration20150331v2](/events/aws-updatefunctionconfiguration20150331v2/) tampering on the same functions.

### Sample Event

**Synthetic scenario.** Draco retrieves `occamy-log-processor` via `GetFunction20150331v2` using a long-term IAM user access key. CloudTrail records `responseElements: null` and does not show whether the pre-signed code URL was downloaded or what environment variables existed. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:40:09Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "GetFunction20150331v2",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.get-function",
  "requestParameters": {
    "functionName": "occamy-log-processor"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000190",
  "eventID": "90000000-0000-4000-8000-000200000191",
  "readOnly": true,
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

- [GetFunction API](https://docs.aws.amazon.com/lambda/latest/api/API_GetFunction.html)
- [Lambda CloudTrail logging](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
