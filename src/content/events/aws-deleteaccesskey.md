---
title: DeleteAccessKey
description: "Deletes an IAM access key permanently."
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

Permanently deletes a long-term IAM access key (`AKIA*`); deleted keys cannot be reactivated. This operation cannot delete temporary `ASIA*` session keys. If `userName` is omitted, IAM targets the signing IAM user (or root user when called as root).

### Security Context

Unauthorized deletion can disrupt workloads or lock out administrators relying on programmatic credentials (`T1531`). Planned key rotation and offboarding routinely delete old keys. Deleting a long-term `AKIA*` key does **not** revoke already-issued temporary `ASIA*` STS sessions (`GetSessionToken` up to 36h, `GetFederationToken` up to 36h, `AssumeRole` up to 12h); revoking active temporary sessions requires an explicit deny policy conditioned on `aws:TokenIssueTime`. Other access keys and console passwords must also be evaluated separately.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: DeleteAccessKey`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Check `errorCode` and `errorMessage` (`responseElements: null` is normal on success).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential/session context; distinguish caller key from deleted key. |
| `requestParameters.accessKeyId` | Target long-term `AKIA` key deleted. |
| `requestParameters.userName` | Target IAM user when specified; omission targets the caller. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not a definitive attacker fingerprint. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from permanent deletion. |

### What to Investigate

1. Confirm the outcome and match the caller, target user, and timing to an approved key-rotation or incident-response ticket.
2. Query historical CloudTrail logs (`userIdentity.accessKeyId == requestParameters.accessKeyId`) or a pre-deletion IAM Credential Report to identify affected automation or operators (`GetAccessKeyLastUsed` returns HTTP 404 `NoSuchEntity` once a key is deleted).
3. Correlate [CreateAccessKey](/events/aws-createaccesskey/) and [UpdateAccessKey](/events/aws-updateaccesskey/) to distinguish planned rotation from unilateral lockout.

### Sample Event

**Synthetic scenario.** An IAM user (`hermione`), authenticated via an MFA-verified temporary IAM user session (`ASIA` key with `sessionContext`), permanently deletes an `AKIA` access key belonging to `ron`. No error fields are shown on success; exact CloudTrail serialization has not been verified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "ASIAHERMIONEEXAMPL23",
    "userName": "hermione",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T14:02:33Z",
        "mfaAuthenticated": "true"
      }
    }
  },
  "eventTime": "2026-04-15T14:21:09Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteAccessKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-access-key",
  "requestParameters": {
    "userName": "ron",
    "accessKeyId": "AKIARONWEASLEYEXMP23"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011001010",
  "eventID": "90000000-0000-4000-8000-000011001011",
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

- [DeleteAccessKey API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccessKey.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
