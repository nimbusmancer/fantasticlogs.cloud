---
title: GetSessionToken
description: "Issues temporary credentials for an IAM user, optionally with MFA context."
tactics:
  - stealth
techniques:
  - T1078.004
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; responseElements.credentials serialization requires lab capture."
---

### Event

Uses long-term IAM-user credentials to obtain a temporary user session. IAM-user duration ranges from 15 minutes to 36 hours, defaulting to 12 hours; root sessions are limited to one hour. This is an authentication operation requiring no explicit IAM permission grant for `sts:GetSessionToken`. It does not assume a role or grant permissions beyond the user's access.

### Security Context

MFA context may satisfy conditions (`aws:MultiFactorAuthPresent`) on later requests; it is not an independent privilege grant. IAM API calls made with `GetSessionToken` credentials require MFA authentication information, and permitted STS calls are limited to `AssumeRole` and `GetCallerIdentity`. Legitimate automation and interactive work use this API. T1078.004 requires evidence of account abuse; issuance itself is not token theft.

### Log Source

AWS CloudTrail management event with `eventSource: sts.amazonaws.com` and `eventName: GetSessionToken`. Unlike `AssumeRole` operations (which log with `readOnly: true`), AWS CloudTrail logs `GetSessionToken` as a write management event (`readOnly: false`) and records `responseElements.credentials` (`accessKeyId`, `expiration`, and `sessionToken`, omitting `secretAccessKey`). Legacy global STS endpoint calls (`sts.amazonaws.com`) log in `us-east-1`, while regional STS calls (`sts.<region>.amazonaws.com`) log in the called Region. Check `errorCode` and `errorMessage` for post-authentication failures (such as invalid MFA `tokenCode` denials); note that pre-authentication SigV4 failures (`InvalidClientTokenId`, `ExpiredToken`, `SignatureDoesNotMatch` from invalid, deleted, or mistyped access keys) are **never** logged in CloudTrail.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.accessKeyId` | Long-term calling IAM user and `AKIA` key; distinguish from the temporary `ASIA` key in `responseElements`. |
| `requestParameters.serialNumber`, `requestParameters.durationSeconds` | MFA device ARN and requested session lifetime; `tokenCode` is omitted from CloudTrail. |
| `responseElements.credentials` | Issued temporary `ASIA` access key ID and expiration for correlating subsequent IAM user-session calls. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, STS Region, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting client context, not a definitive attacker fingerprint. |
| `errorCode`, `errorMessage` | Distinguish post-authentication failures (such as `AccessDenied` on an invalid MFA `tokenCode`) from issued sessions; pre-authentication SigV4 failures (`InvalidClientTokenId`, `ExpiredToken`, `SignatureDoesNotMatch`) are never recorded in CloudTrail. |

### What to Investigate

1. Confirm the outcome and compare the caller, source IP, and timing with an approved workflow. Review failed attempts separately.
2. Verify the initiating user, credential provenance, and expected workflow. Absence of `serialNumber` alone is not proof of abuse.
3. Review MFA validation and policy conditions on downstream requests; distinguish ordinary `IAMUser` temporary sessions (`ASIA` key + `sessionContext`) from `AssumedRole` sessions.
4. Correlate subsequent IAM and [AssumeRole](/events/aws-assumerole/) activity by `responseElements.credentials.accessKeyId` and apply explicit-deny containment controls rather than assuming source-key rotation revokes active temporary sessions.

### Sample Event

**Synthetic scenario.** Hermione requests a 12-hour MFA-authenticated temporary user session using her long-term `AKIA` key and virtual MFA device ARN (`hermione-totp`). The one-time `tokenCode` is omitted from CloudTrail; exact `responseElements.credentials` serialization and timestamp formatting remain unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "AKIAHERMIONEEXAMPL01",
    "userName": "hermione"
  },
  "eventTime": "2026-04-15T14:11:09Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "GetSessionToken",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sts.get-session-token",
  "requestParameters": {
    "serialNumber": "arn:aws:iam::555123456789:mfa/hermione-totp",
    "durationSeconds": 43200
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIAHERMIONEEXAMPL23",
      "expiration": "Apr 16, 2026, 2:11:09 AM",
      "sessionToken": "<redacted-synthetic-session-token>"
    }
  },
  "requestID": "90000000-0000-4000-8000-000101000110",
  "eventID": "90000000-0000-4000-8000-000101000111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [GetSessionToken API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html)
- [IAM and STS CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
