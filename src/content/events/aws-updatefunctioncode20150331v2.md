---
title: UpdateFunctionCode20150331v2
description: "Updates the unpublished code of a Lambda function."
tactics:
  - execution
  - persistence
  - privilege-escalation
techniques:
  - T1648
  - T1546
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Updates the deployment package (ZIP/S3) or container image used by the unpublished `$LATEST` version of an AWS Lambda function. Setting `publish: true` creates a new immutable published version; aliases pinned to an older version do not automatically switch. For container images, Lambda resolves the supplied tag to a digest rather than automatically tracking later tag overwrites.

### Security Context

Modifying code executed by an established event trigger can establish serverless code execution (`T1648`), persistence (`T1546`), and privilege escalation when backdooring a function attached to a privileged execution role (direct parity with GCP `FunctionService.UpdateFunction`). Because `lambda:Invoke` is an opt-in Data Event disabled by default, `UpdateFunctionCode20150331v2` is also a primary control-plane indicator for `T1648`. Normal CI/CD deployments use the same API; the update alone does not execute the package or prove it contains malicious code.

### Log Source

CloudTrail management event with `eventSource: lambda.amazonaws.com` and `eventName: UpdateFunctionCode20150331v2`. The `20150331v2` dated API suffix appears in the CloudTrail `eventName`, whereas AWS API docs use `UpdateFunctionCode`. Inspect `errorCode`, `errorMessage`, and final `lastUpdateStatus`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.functionName` | Target Lambda function being modified. |
| `requestParameters.s3Bucket`, `requestParameters.s3Key`, `requestParameters.s3ObjectVersion`, `requestParameters.imageUri` | Deployment artifact source (note: direct inline `zipFile` uploads are not logged verbatim in CloudTrail). |
| `requestParameters.publish` | Whether a new immutable version was published (`false` updates `$LATEST` only). |
| `responseElements.role`, `responseElements.lastUpdateStatus`, `responseElements.revisionId` | Function execution role, update state (`InProgress`), and revision correlation ID. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and CI/CD vs. manual CLI context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Lambda Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected code updates from accepted deployments. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target function, and timing with approved CI/CD deployments.
2. Verify artifact provenance (`s3Bucket`/`s3Key`, ECR digest, or direct `GetFunction` download) and diff the deployed code against source control.
3. Inspect the function's execution role (`responseElements.role`), triggers, aliases, and nearby [UpdateFunctionConfiguration20150331v2](/events/aws-updatefunctionconfiguration20150331v2/) changes.
4. Correlate subsequent [Invoke](/events/aws-invoke/) data events, CloudWatch Logs, and CloudTrail calls made by the function's execution role.

### Sample Event

**Synthetic scenario.** Draco updates `$LATEST` of `occamy-log-processor` from an S3 ZIP package with `publish: false` using a long-term IAM user access key. The response shows `lastUpdateStatus: InProgress` and does not establish execution. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:42:19Z",
  "eventSource": "lambda.amazonaws.com",
  "eventName": "UpdateFunctionCode20150331v2",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/lambda.update-function-code",
  "requestParameters": {
    "functionName": "occamy-log-processor",
    "s3Bucket": "fantasticlogs-niffler-archive",
    "s3Key": "staging/lambda-deploys/occamy-log-processor.zip",
    "publish": false
  },
  "responseElements": {
    "functionName": "occamy-log-processor",
    "functionArn": "arn:aws:lambda:us-east-1:555123456789:function:occamy-log-processor",
    "runtime": "python3.11",
    "role": "arn:aws:iam::555123456789:role/OccamyPipelineRole",
    "handler": "handler.lambda_handler",
    "codeSize": 4827193,
    "description": "OCCAMY ingest log processor",
    "timeout": 60,
    "memorySize": 512,
    "lastModified": "2026-04-15T21:42:19.512+0000",
    "version": "$LATEST",
    "tracingConfig": {
      "mode": "PassThrough"
    },
    "revisionId": "90000000-0000-4000-8000-0001f0e0d0c0",
    "state": "Active",
    "lastUpdateStatus": "InProgress"
  },
  "requestID": "90000000-0000-4000-8000-000111001010",
  "eventID": "90000000-0000-4000-8000-000111001011",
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

- [UpdateFunctionCode API](https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionCode.html)
- [Lambda CloudTrail logging](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
