---
title: InvokeModel
description: "Invokes an Amazon Bedrock foundation model, provisioned throughput, or custom fine-tuned model for generative AI inference."
tactics:
  - impact
techniques:
  - T1496.004
csp: AWS
service: AWS - Bedrock
tags: ["AWS", "Bedrock", "AI Security", "LLMjacking"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; Bedrock InvokeModel CloudTrail requestParameters.modelId and managementEvent behavior await lab capture."
---

### Event

Executes a synchronous inference request (`bedrock:InvokeModel`) against an Amazon Bedrock foundation model, cross-Region inference profile, or private custom fine-tuned model (`requestParameters.modelId`). Companion runtime APIs include `InvokeModelWithResponseStream`, `Converse`, and `ConverseStream`. Unlike Bedrock Agents/Knowledge Bases (`InvokeAgent`, `Retrieve` — which are Data Events), `InvokeModel` and `Converse` are logged as CloudTrail **Management Events** by default, recording caller metadata and `modelId` while omitting prompt inputs and generated outputs.

### Security Context

Stolen AWS IAM credentials are actively targeted for **LLMjacking** (`T1496.004` — Cloud Service Hijacking), where adversaries exploit victim AWS accounts to proxy and resell expensive frontier-model API tokens (such as Claude Opus/Sonnet, Llama, or Nova) at scale, running up tens of thousands of dollars in inference charges within hours. Attackers may also probe `ListFoundationModels` / `GetModelInvocationLoggingConfiguration`, activate restricted models via `PutUseCaseForModelAccess`, `CreateFoundationModelAgreement`, or AWS Marketplace agreements (`CreateAgreementRequest` / `AcceptAgreementRequest` under `agreement-marketplace.amazonaws.com`, authorized by IAM permission `aws-marketplace:Subscribe`), or query private fine-tuned models. Production AI apps generate high volumes of `InvokeModel` calls from dedicated workload IAM roles, so alert on first-time callers, long-term IAM user keys (`AKIA...`), unusual `awsRegion` bursts, or invocations right after logging disablement.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: bedrock.amazonaws.com` and `eventName: InvokeModel` (monitor alongside `InvokeModelWithResponseStream`, `Converse`, `ConverseStream`, and `CreateModelCustomizationJob`). Prompt and response text are **never** written to CloudTrail; require Bedrock Model Invocation Logging (S3/CloudWatch) for payload inspection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Foundation model inference call (`InvokeModel`; also monitor `InvokeModelWithResponseStream`, `Converse`, `ConverseStream`). |
| `requestParameters.modelId` | Target foundation model or custom fine-tuned model ARN/ID (watch high-cost frontier models or private custom models). |
| `userIdentity.arn` | Principal invoking the model; alert on long-term IAM users, compromised CI roles, or principals that never previously used Bedrock. |
| `sourceIPAddress` | Client IP issuing inference requests; external VPS/proxy IPs strongly indicate LLMjacking. |
| `awsRegion` | Region targeted; LLMjackers frequently fan out across multiple Regions (`us-east-1`, `us-west-2`, `eu-central-1`) to evade per-Region quotas. |
| `errorCode` | `AccessDeniedException` or `ThrottlingException` bursts reveal model probing and quota exhaustion. |

### What to Investigate

1. Aggregate `InvokeModel` / `InvokeModelWithResponseStream` / `Converse` call counts by `userIdentity.arn`, `sourceIPAddress`, `awsRegion`, and `requestParameters.modelId` to identify sudden volume spikes or multi-Region fan-out.
2. Check for classic LLMjacking precursors by the same caller: [DeleteModelInvocationLoggingConfiguration](/events/aws-deletemodelinvocationloggingconfiguration/), `GetModelInvocationLoggingConfiguration`, `ListFoundationModels`, `ListCustomModels`, `PutUseCaseForModelAccess`, `CreateFoundationModelAgreement`, or Marketplace model-agreement events (`CreateAgreementRequest` / `AcceptAgreementRequest` under `eventSource: agreement-marketplace.amazonaws.com`—note `aws-marketplace:Subscribe` is the IAM permission rather than a CloudTrail `eventName`).
3. Review Bedrock Model Invocation Logs (if enabled) and CloudWatch `InputTokenCount` / `OutputTokenCount` metrics to assess cost impact and check whether proprietary custom models or Knowledge Bases (`RetrieveAndGenerate`) were queried.
4. Immediately revoke compromised credentials and apply SCP/IAM restrictions limiting `bedrock:InvokeModel*` to approved workload roles and model ARNs.

### Sample Event

**Synthetic scenario.** Draco invokes `anthropic.claude-3-7-sonnet-20250219-v1:0` from an external IP using Boto3 via a long-term IAM user access key. Exact CloudTrail `requestParameters` fields remain unverified against a live lab capture.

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
  "eventTime": "2026-04-15T21:02:49Z",
  "eventSource": "bedrock.amazonaws.com",
  "eventName": "InvokeModel",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "Boto3/1.35.42 Python/3.12.7 Linux/6.8.0-1015-cloud-amd64 Botocore/1.35.42",
  "requestParameters": {
    "modelId": "anthropic.claude-3-7-sonnet-20250219-v1:0",
    "contentType": "application/json",
    "accept": "application/json"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000151",
  "eventID": "90000000-0000-4000-8000-000300000152",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "bedrock-runtime.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon Bedrock Runtime API: InvokeModel](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModel.html)
- [Logging Amazon Bedrock API calls with AWS CloudTrail](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html)
- [Logging AWS Marketplace API calls with AWS CloudTrail](https://docs.aws.amazon.com/marketplace/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1496.004](https://attack.mitre.org/techniques/T1496/004/)
