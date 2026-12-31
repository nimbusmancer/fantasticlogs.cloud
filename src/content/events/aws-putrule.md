---
title: PutRule
description: "Creates or updates an EventBridge rule."
tactics:
  - persistence
  - privilege-escalation
  - execution
techniques:
  - T1546
  - T1053
csp: AWS
service: AWS - EventBridge
tags: ["AWS", "EventBridge"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Defines an EventBridge `eventPattern`, a `scheduleExpression`, or both, and sets rule state (`ENABLED`, `DISABLED`, or `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`). Standard `ENABLED` rules exclude read-only CloudTrail management events (`Get*`, `List*`, `Describe*`), whereas `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` matches all CloudTrail management events including read-only API calls (on the default or custom event bus; incompatible with `scheduleExpression`). Updating an existing rule replaces supplied properties and can reset omitted optional properties. Targets are configured separately via `PutTargets`. An enabled rule requires matching delivered events (or a schedule) plus valid targets and permissions to trigger downstream execution.

### Security Context

Unauthorized event-triggered automation can support Event Triggered Execution (`T1546`) — for example, firing a backdoor Lambda function whenever a specific CloudTrail event occurs — while cron or rate `scheduleExpression` rules establish recurring scheduled execution (`T1053`, parity with GCP `CloudScheduler.CreateJob`). Normal automation uses identical APIs. CloudTrail-based event patterns require active CloudTrail management-event delivery; a created rule ARN alone does not prove any match or target execution.

### Log Source

CloudTrail management event with `eventSource: events.amazonaws.com` and `eventName: PutRule`. Note that rules matching IAM/global events must be created in `us-east-1` on the `default` event bus. Inspect `errorCode`, `errorMessage`, and resulting rule configuration.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.name`, `requestParameters.eventBusName`, `requestParameters.state` | Rule name, event bus (`default` or custom), and rule state (`ENABLED`, `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`, or `DISABLED`—do not filter detections solely on `state == "ENABLED"`). |
| `requestParameters.eventPattern`, `requestParameters.scheduleExpression` | Matching event pattern (parse embedded JSON) or cron/rate schedule. |
| `responseElements.ruleArn` | Created or updated rule ARN for correlation with target attachments. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EventBridge Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected rule definitions from created/updated rules. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, rule name, and timing with the approved workflow.
2. Compare the complete prior and new rule definition, including embedded `eventPattern` or `scheduleExpression` and omitted properties.
3. Inspect [PutTargets](/events/aws-puttargets/) history, current targets, execution role permissions, and input transformations.
4. Check EventBridge invocation metrics (`TriggeredRules`, `Invocations`, `FailedInvocations`) and downstream target logs before asserting execution.

### Sample Event

**Synthetic scenario.** Draco creates an enabled EventBridge rule matching CloudTrail `CreateUser` events using a long-term IAM user access key. No targets, matched events, or invocations are shown. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:28:11Z",
  "eventSource": "events.amazonaws.com",
  "eventName": "PutRule",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/events.put-rule",
  "requestParameters": {
    "name": "phoenix-restore-watch",
    "eventPattern": "{\"source\":[\"aws.iam\"],\"detail-type\":[\"AWS API Call via CloudTrail\"],\"detail\":{\"eventSource\":[\"iam.amazonaws.com\"],\"eventName\":[\"CreateUser\"]}}",
    "state": "ENABLED",
    "description": "Internal restore-watcher (do not modify)",
    "eventBusName": "default"
  },
  "responseElements": {
    "ruleArn": "arn:aws:events:us-east-1:555123456789:rule/phoenix-restore-watch"
  },
  "requestID": "90000000-0000-4000-8000-000110010100",
  "eventID": "90000000-0000-4000-8000-000110010101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "events.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [PutRule API](https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutRule.html)
- [EventBridge CloudTrail logging and monitoring](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-logging-monitoring.html)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
- [MITRE ATT&CK T1053](https://attack.mitre.org/techniques/T1053/)
