---
title: StartSession
description: "Starts an SSM Session Manager session."
tactics:
  - lateral-movement
  - execution
techniques:
  - T1651
  - T1021.008
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Starts an AWS Systems Manager Session Manager session with a managed EC2 instance or hybrid node. The optional `documentName` determines whether the session opens an interactive shell (default), SSH tunnel (`AWS-StartSSHSession`), or port forwarding (`AWS-StartPortForwardingSession` / `AWS-StartPortForwardingSessionToRemoteHost`); session creation alone is not a command transcript.

### Security Context

Unauthorized Session Manager use can execute interactive commands or tunnel traffic into private subnets without opening inbound SSH/RDP security groups (T1651 and T1021.008). Ordinary operational support uses the same API. Do not infer shell commands solely from session lifecycle events.

### Log Source

CloudTrail management event with `eventSource: ssm.amazonaws.com` and `eventName: StartSession`. CloudTrail redacts `responseElements.tokenValue` and `streamUrl` as `HIDDEN_DUE_TO_SECURITY_REASONS`. Inspect `errorCode`, `errorMessage`, and follow-up session logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.target`, `requestParameters.documentName`, `requestParameters.parameters` | Target managed node (`i-...` / `mi-...`), session document (shell vs. SSH or port forwarding), and parameters. |
| `responseElements.sessionId` | Session identifier for correlating `ResumeSession`, `TerminateSession`, and S3/CloudWatch session transcripts. |
| `responseElements.tokenValue`, `responseElements.streamUrl` | Redacted in CloudTrail (`HIDDEN_DUE_TO_SECURITY_REASONS`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, SSM Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied or offline-agent session attempts from established sessions. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target node, `documentName` (especially port-forwarding documents), and timing with approved operations.
2. Correlate [ResumeSession](/events/aws-resumesession/), `TerminateSession`, and [SendCommand](/events/aws-sendcommand/) activity for the same caller or target.
3. Review configured S3 or CloudWatch Logs Session Manager transcripts where enabled (`sessionId` matches the log stream/object). Note that SSH and port-forwarding session content is not logged by Session Manager.
4. Correlate host-level telemetry and unusual IMDS role activity (`AssumedRole` with `sessionName` matching `requestParameters.target`).

### Sample Event

**Synthetic scenario.** Draco initiates a default interactive Session Manager session to `i-0123456789abcdef0` using a long-term IAM user access key. The record provides no command transcript or proof of subsequent host activity. Exact CloudTrail field presence and redaction markers remain unverified against a captured event.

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
  "eventTime": "2026-04-15T19:58:24Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "StartSession",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ssm.start-session",
  "requestParameters": {
    "target": "i-0123456789abcdef0"
  },
  "responseElements": {
    "sessionId": "draco-0123456789abcdef0",
    "tokenValue": "HIDDEN_DUE_TO_SECURITY_REASONS",
    "streamUrl": "HIDDEN_DUE_TO_SECURITY_REASONS"
  },
  "requestID": "90000000-0000-4000-8000-000110110110",
  "eventID": "90000000-0000-4000-8000-000110110111",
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

- [StartSession API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartSession.html)
- [Logging Session Manager activity](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-logging.html)
- [SSM CloudTrail logging](https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
