---
title: DeleteLoginProfile
description: Deletes the target user’s AWS console password without deleting access keys.
tactics:
  - impact
techniques:
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes the target IAM user's console password without deleting the user or their programmatic access keys. `UserName` is optional (`Required: No`): omitting it targets the calling IAM user, and it is also omitted during centralized member-account root-password removal through the `sts:AssumeRoot` workflow.

### Security Context

Unauthorized password removal can lock out legitimate administrators from the AWS Management Console (`T1531`). Approved offboarding or federation migration produces the same event. Existing access keys and active sessions must be assessed separately.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: DeleteLoginProfile`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.userName` | Optional target IAM user (when omitted, defaults to the calling principal—inspect `userIdentity.type` and `userIdentity.sessionContext.assumedRoot` to distinguish self-service IAM user deletions from centralized root-password removal via `AssumeRoot`). |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and client context. |
| `recipientAccountId`, `awsRegion`, `eventID`, `requestID` | Account, recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed deletion (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm authorization and identify the target user separately from the caller.
2. Check remaining access keys, federation paths, and active sessions.
3. Correlate [ConsoleLogin](/events/aws-consolelogin/), [CreateLoginProfile](/events/aws-createloginprofile/), and [DeleteAccessKey](/events/aws-deleteaccesskey/).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) removes the console password for `hermione`. Remaining programmatic keys and active sessions are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:55:48Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteLoginProfile",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-login-profile",
  "requestParameters": {
    "userName": "hermione"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011101000",
  "eventID": "90000000-0000-4000-8000-000011101001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
  }
}
```

### Sources

- [DeleteLoginProfile API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteLoginProfile.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
