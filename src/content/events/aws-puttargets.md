---
title: PutTargets
description: "Adds or updates targets associated with an EventBridge rule."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1546
csp: AWS
service: AWS - EventBridge
tags: ["AWS", "EventBridge"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Associates target IDs with an EventBridge rule along with optional execution roles, input transformations, retry settings, or dead-letter queues. The operation can partially fail even with an HTTP 200 response; inspect `failedEntryCount` and `failedEntries`. Configuration propagation and successful event delivery are separate.

### Security Context

Unauthorized targets can support event-triggered persistence (T1546) or covert event forwarding. Cross-account targets require compatible execution-role permissions (`iam:PassRole` on `roleArn` when specified) and/or permitting resource policies on the target. Target association alone does not prove invocation or payload behavior.

### Log Source

CloudTrail management event with `eventSource: events.amazonaws.com` and `eventName: PutTargets`. Inspect `errorCode`, `errorMessage`, and `responseElements.failedEntries` before assuming all targets were attached.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.rule`, `requestParameters.eventBusName` | Target EventBridge rule and event bus. |
| `requestParameters.targets` | Target IDs, ARNs (watch for external account IDs or API Destinations), `roleArn`, and input transforms. |
| `responseElements.failedEntryCount`, `responseElements.failedEntries` | Per-target attachment errors within an HTTP 200 response. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EventBridge Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish top-level rejections from accepted target registrations. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, rule, and targets with the approved workflow.
2. Correlate the parent [PutRule](/events/aws-putrule/) definition and compare every submitted target ARN and `roleArn` (check [PassRole](/events/aws-passrole/) requirements) against approved destinations.
3. Verify whether the target ARN belongs to an external AWS account or invokes a Lambda function, SSM Run Command, ECS task, or Step Function.
4. Check `failedEntries`, EventBridge delivery metrics, dead-letter records, and actual downstream execution logs.

### Sample Event

**Synthetic scenario.** Draco associates a same-Region cross-account Lambda target (`555666661337`) and execution role with `phoenix-restore-watch` using a long-term IAM user access key. `failedEntryCount: 0` does not prove the separately required target resource policy exists or that any event was delivered. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:28:42Z",
  "eventSource": "events.amazonaws.com",
  "eventName": "PutTargets",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/events.put-targets",
  "requestParameters": {
    "rule": "phoenix-restore-watch",
    "eventBusName": "default",
    "targets": [
      {
        "id": "1",
        "arn": "arn:aws:lambda:us-east-1:555666661337:function:phoenix-credential-issuer",
        "roleArn": "arn:aws:iam::555123456789:role/EventBridgeCrossAccountInvokeRole"
      }
    ]
  },
  "responseElements": {
    "failedEntryCount": 0,
    "failedEntries": []
  },
  "requestID": "90000000-0000-4000-8000-000110010110",
  "eventID": "90000000-0000-4000-8000-000110010111",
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

- [PutTargets API](https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutTargets.html)
- [Cross-account EventBridge targets](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-cross-account.html)
- [EventBridge CloudTrail logging and monitoring](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-logging-monitoring.html)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
