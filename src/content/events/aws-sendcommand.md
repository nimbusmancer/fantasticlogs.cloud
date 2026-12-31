---
title: SendCommand
description: "Submits an SSM Run Command document to managed nodes."
tactics:
  - execution
techniques:
  - T1651
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; parameters redaction in requestParameters and responseElements requires lab capture."
---

### Event

Submits an AWS Systems Manager Run Command document with parameters to explicitly selected `instanceIds` or tag-based `targets`. Delivery and execution depend on the document, OS platform, SSM Agent connectivity, and IAM permissions. Command acceptance (`Pending`) must be distinguished from each node's actual invocation and plugin exit status.

### Security Context

An unauthorized `AWS-RunShellScript` or `AWS-RunPowerShellScript` invocation can execute arbitrary commands across EC2 or hybrid managed nodes without SSH or RDP (`T1651`). Legitimate fleet administration uses the same operation. Because AWS CloudTrail redacts `requestParameters.parameters` to `HIDDEN_DUE_TO_SECURITY_REASONS`, CloudTrail alone cannot reveal the executed commands — detections that match script text directly in CloudTrail will miss real executions.

### Log Source

CloudTrail management event with `eventSource: ssm.amazonaws.com` and `eventName: SendCommand`. CloudTrail automatically replaces `requestParameters.parameters` (where shell scripts and arguments live) with `"HIDDEN_DUE_TO_SECURITY_REASONS"` to avoid exposing secrets passed inline. To recover the actual submitted parameters, pivot on `responseElements.command.commandId` using `ssm:ListCommands` (`--command-id <commandId>`); use `ssm:ListCommandInvocations` (`--details`) or `ssm:GetCommandInvocation` for per-instance execution status and stdout/stderr, alongside configured S3/CloudWatch output destinations or host SSM Agent logs (`/var/log/amazon/ssm/` on Linux; `C:\ProgramData\Amazon\SSM\Logs\` on Windows).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.documentName`, `requestParameters.documentVersion` | Requested SSM document (for example, `AWS-RunShellScript` or `AWS-RunPowerShellScript`) and version. |
| `requestParameters.parameters` | Redacted in CloudTrail (`HIDDEN_DUE_TO_SECURITY_REASONS`); pivot to SSM invocation history or host logs for script text. |
| `requestParameters.instanceIds`, `requestParameters.targets` | Explicitly targeted instances or tag selectors. |
| `responseElements.command.commandId`, `responseElements.command.status` | Correlation ID for `ListCommands` (unredacted `Parameters`) and `ListCommandInvocations` / `GetCommandInvocation` (status and output), plus initial `Pending` state. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, SSM Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected command submissions from queued commands. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, `documentName`, target instances, and timing with approved operations.
2. Pivot immediately on `responseElements.command.commandId` via `ssm:ListCommands` (`--command-id <commandId>`) to recover the unredacted submitted `Parameters` (shell script/arguments redacted in CloudTrail—neither `ListCommandInvocations` nor `GetCommandInvocation` returns `Parameters`), and call `ssm:ListCommandInvocations` (`--details`) or `ssm:GetCommandInvocation` for per-node execution status and stdout/stderr (retained by SSM for 30 days by default).
3. Inspect configured S3 output buckets, CloudWatch Logs groups, and host-side SSM Agent logs plus endpoint process telemetry on every targeted instance.
4. Correlate nearby [StartSession](/events/aws-startsession/), [CreateAssociation](/events/aws-createassociation/), and anomalous IMDS role activity (`AssumedRole` with the targeted `instanceId` as the session-name suffix in `userIdentity.arn` and `userIdentity.principalId`).

### Sample Event

**Synthetic scenario.** Draco submits `AWS-RunShellScript` to `i-0123456789abcdef0` using a long-term IAM user access key (optional `requestParameters.documentVersion` and `requestParameters.targets` are omitted because explicit `instanceIds` and the default document version are used). Consistent with real CloudTrail behavior, `requestParameters.parameters` is redacted as `HIDDEN_DUE_TO_SECURITY_REASONS`, and the response shows `status: Pending`. Exact CloudTrail field presence and whether `responseElements.command` omits or redacts `parameters` remain unverified against a captured event.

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
  "eventTime": "2026-04-15T20:14:06Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "SendCommand",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ssm.send-command",
  "requestParameters": {
    "instanceIds": [
      "i-0123456789abcdef0"
    ],
    "documentName": "AWS-RunShellScript",
    "parameters": "HIDDEN_DUE_TO_SECURITY_REASONS"
  },
  "responseElements": {
    "command": {
      "commandId": "90000000-0000-4000-8000-0001a0b0c0d0",
      "documentName": "AWS-RunShellScript",
      "status": "Pending",
      "statusDetails": "Pending",
      "instanceIds": [
        "i-0123456789abcdef0"
      ],
      "requestedDateTime": "Apr 15, 2026 8:14:06 PM",
      "comment": "",
      "timeoutSeconds": 3600
    }
  },
  "requestID": "90000000-0000-4000-8000-000110100110",
  "eventID": "90000000-0000-4000-8000-000110100111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [SendCommand API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendCommand.html)
- [SSM Command API object (ListCommands)](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_Command.html)
- [SSM CloudTrail logging](https://docs.aws.amazon.com/systems-manager/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
