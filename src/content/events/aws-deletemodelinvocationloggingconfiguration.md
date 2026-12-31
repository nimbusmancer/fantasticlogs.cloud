---
title: DeleteModelInvocationLoggingConfiguration
description: "Deletes the Amazon Bedrock model invocation logging configuration in an AWS Region, blinding prompt and response audit telemetry for foundation models."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - Bedrock
tags: ["AWS", "Bedrock", "AI Security"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; Bedrock CloudTrail eventSource and requestParameters fields await lab capture."
---

### Event

Removes the regional Amazon Bedrock model invocation logging configuration (`bedrock:DeleteModelInvocationLoggingConfiguration`), halting delivery of LLM prompt inputs, completion outputs, token usage, and multimodal payloads to Amazon S3 and Amazon CloudWatch Logs. Because CloudTrail records only API call metadata for `InvokeModel`/`Converse`—never prompt text or responses—model invocation logging is the sole content-level audit trail for generative AI activity in AWS.

### Security Context

Disabling Bedrock model invocation logging blinds security teams to LLMjacking (unauthorized high-cost foundation-model inference resale), prompt injection testing, proprietary fine-tuned model extraction, and sensitive data exfiltration through AI pipelines (`T1685.002`). Companion `PutModelInvocationLoggingConfiguration` calls can similarly blind auditing stealthily by setting `textDataDeliveryEnabled: false` or redirecting logs to an unmonitored bucket. Because model invocation logging is configured once per Region and rarely deleted in production, any unplanned `DeleteModelInvocationLoggingConfiguration` call is a high-fidelity GenAI defense-impairment alert.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: bedrock.amazonaws.com` and `eventName: DeleteModelInvocationLoggingConfiguration`. Monitor alongside `PutModelInvocationLoggingConfiguration` across every Region where Bedrock models are enabled.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Disables regional Bedrock prompt/response logging (`DeleteModelInvocationLoggingConfiguration`). |
| `awsRegion` | Specific AWS Region where LLM invocation logging was blinded (check all Bedrock-enabled Regions). |
| `userIdentity.arn` | Principal removing AI audit telemetry; verify against authorized platform/MLOps security roles. |
| `sourceIPAddress` | Source IP issuing the disablement; correlate with `userAgent`. |
| `recipientAccountId` | Affected AWS account hosting Amazon Bedrock workloads. |
| `eventTime` | Start of the prompt/response logging blind window; pivot forward into `InvokeModel` and `Converse` calls. |

### What to Investigate

1. Confirm authorization immediately and check all AWS Regions for repeated `DeleteModelInvocationLoggingConfiguration` or `PutModelInvocationLoggingConfiguration` edits weakening delivery toggles.
2. Pivot forward in CloudTrail for surges in [InvokeModel](/events/aws-invokemodel/), `InvokeModelWithResponseStream`, `Converse`, `CreateModelCustomizationJob`, `CreateFoundationModelAgreement`, `ListFoundationModels`, and AWS Marketplace agreement events (`CreateAgreementRequest` / `AcceptAgreementRequest` under `eventSource: agreement-marketplace.amazonaws.com`—note that `aws-marketplace:Subscribe` is an IAM permission action rather than a CloudTrail `eventName`, though failed automatic Bedrock subscriptions log `AccessDeniedException` on `bedrock.amazonaws.com` referencing `aws-marketplace:Subscribe`).
3. Check for broader cloud logging impairment by the same caller: [StopLogging](/events/aws-stoplogging/), [DeleteLogGroup](/events/aws-deleteloggroup/), or [DeleteTrail](/events/aws-deletetrail/).
4. Re-enable Bedrock model invocation logging immediately and enforce an SCP denying `bedrock:DeleteModelInvocationLoggingConfiguration`.

### Sample Event

**Synthetic scenario.** Draco deletes the Amazon Bedrock model invocation logging configuration in `us-east-1` via AWS CLI before invoking foundation models. Exact CloudTrail serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T21:01:12Z",
  "eventSource": "bedrock.amazonaws.com",
  "eventName": "DeleteModelInvocationLoggingConfiguration",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/bedrock.delete-model-invocation-logging-configuration",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000141",
  "eventID": "90000000-0000-4000-8000-000300000142",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "bedrock.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon Bedrock API: DeleteModelInvocationLoggingConfiguration](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteModelInvocationLoggingConfiguration.html)
- [Monitor model invocation using CloudWatch Logs and Amazon S3](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html)
- [Logging AWS Marketplace API calls with AWS CloudTrail](https://docs.aws.amazon.com/marketplace/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
