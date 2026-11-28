---
title: ResumeSession
description: "Reconnects to a disconnected SSM Session Manager session."
tactics:
  - lateral-movement
  - execution
techniques:
  - T1651
  - T1021
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
reviewNote: "Documentation reviewed: September 30, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Requests reconnection to an existing disconnected session, subject to authorization and session eligibility. It does not recreate a terminated or expired session or establish that arbitrary callers can take over another user’s connection.

### Security Context

Unauthorized remote administration can support cloud-tool execution or lateral movement (T1651/T1021). Ordinary support uses the same API. Do not infer shell commands solely from session lifecycle events.

### Log Source

CloudTrail management event with `eventSource: ssm.amazonaws.com` and `eventName: ResumeSession`. Inspect errorCode/errorMessage and follow-up state. A missing or null response body does not alone establish success or failure.

### Key Fields

Fields below refer to requestParameters unless otherwise noted. Exact CloudTrail serialization should be checked against the original record.

| Field | Investigation value |
| --- | --- |
| `target, documentName, parameters` | For StartSession, node and session mode; recover these from the originating event when resuming. |
| `sessionId` | Correlate the session lifecycle without parsing a node ID out of the session identifier. |
| `userIdentity`, `eventTime`, `awsRegion`, `eventID` (top level) | Caller/session, timeline, Region, and correlation identifiers. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target, and timing with the approved workflow.
2. Verify caller permissions, original session owner, target, selected document, and maintenance approval.
3. Correlate start, resume, and termination records with managed-node evidence.
4. Review configured S3/CloudWatch session logs where available. SSH and port-forwarding session content logging is unsupported; CloudTrail lifecycle records are not transcripts.

### Sample Event

**Synthetic scenario.** The record illustrates reconnection to the earlier synthetic session. It provides no command history or proof of subsequent host activity.

Exact CloudTrail field presence, response nesting, redaction, and timestamp formatting remain unverified against captured logs. Illustrative names do not establish intent or downstream behavior.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T18:51:02Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T20:01:08Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "ResumeSession",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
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

- [Operation documentation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_ResumeSession.html)
- [Related AWS guidance](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-logging.html)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
- [MITRE ATT&CK T1021](https://attack.mitre.org/techniques/T1021/)
