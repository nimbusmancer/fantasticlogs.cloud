---
title: ResumeSession
description: "Reconnects to a disconnected SSM Session Manager session."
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

Requests reconnection to an existing disconnected AWS Systems Manager Session Manager session, subject to authorization and session eligibility. It does not recreate a terminated or expired session or allow arbitrary callers to hijack another user's connection. Target instance ID, document name, and parameters are not repeated in `ResumeSession`; recover them from the originating `StartSession` record.

### Security Context

Unauthorized Session Manager use can support Cloud Administration Command (T1651) and Direct Cloud VM Connections (T1021.008). Ordinary operational support uses the same API. Do not infer shell commands solely from session lifecycle events.

### Log Source

CloudTrail management event with `eventSource: ssm.amazonaws.com` and `eventName: ResumeSession`. Inspect `errorCode`, `errorMessage`, and follow-up session state. CloudTrail redacts `responseElements.tokenValue` and `streamUrl` as `HIDDEN_DUE_TO_SECURITY_REASONS`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.sessionId` | Session identifier to correlate with originating `StartSession` (which carries `target` and `documentName`) and `TerminateSession`. |
| `responseElements.tokenValue`, `responseElements.streamUrl` | Redacted in CloudTrail (`HIDDEN_DUE_TO_SECURITY_REASONS`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and client origin (note whether IP changed since `StartSession`). |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, SSM Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied or expired-session reconnection attempts from resumed sessions. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, source IP, and timing with the originating [StartSession](/events/aws-startsession/) event and approved maintenance.
2. Recover the target managed node, document name (interactive shell vs. port forwarding / SSH), and session parameters from `StartSession`.
3. Correlate start, resume, and termination records (`TerminateSession`) with host-level telemetry on the target instance.
4. Review configured S3 or CloudWatch Logs Session Manager transcripts where enabled. Note that SSH and port-forwarding session content is not recorded in Session Manager logs.

### Sample Event

**Synthetic scenario.** Draco reconnects to an existing synthetic Session Manager session using a long-term IAM user access key. The record provides no target node ID, command history, or proof of subsequent host activity. Exact CloudTrail field presence and redaction markers remain unverified against a captured event.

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
  "eventTime": "2026-04-15T20:01:08Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "ResumeSession",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ssm.resume-session",
  "requestParameters": {
    "sessionId": "draco-0123456789abcdef0"
  },
  "responseElements": {
    "sessionId": "draco-0123456789abcdef0",
    "tokenValue": "HIDDEN_DUE_TO_SECURITY_REASONS",
    "streamUrl": "HIDDEN_DUE_TO_SECURITY_REASONS"
  },
  "requestID": "90000000-0000-4000-8000-000110100010",
  "eventID": "90000000-0000-4000-8000-000110100011",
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

- [ResumeSession API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_ResumeSession.html)
- [Logging Session Manager activity](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-logging.html)
- [SSM CloudTrail logging](https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
