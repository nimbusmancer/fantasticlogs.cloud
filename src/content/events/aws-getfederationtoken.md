---
title: GetFederationToken
description: "Issues temporary federated-user credentials using long-term IAM-user credentials."
tactics:
  - stealth
techniques:
  - T1078.004
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Issues a federated-user session, not an assumed-role session. IAM-user requests require long-term credentials; durations range from 900 to 129,600 seconds (36 hours), defaulting to 43,200 seconds (12 hours). Root-issued sessions have a one-hour maximum. Inline or managed session policies constrain identity-policy grants; a wildcard session policy cannot independently grant administrator access. Without session policies there are no identity-derived grants, though direct resource-policy grants to the federated session need separate evaluation.

### Security Context

Legitimate identity brokers use this API. An adversary with usable long-term credentials could obtain temporary federated sessions for continued access (contextual T1078.004). Issuance is not token theft, so T1528 is not mapped. Do not assume rotating a source key is a complete containment action; investigate issued sessions and applicable explicit denies. Nor should a session be described as irrevocable: permission changes and explicit denies on the calling user or resource can restrict active sessions.

### Log Source

AWS CloudTrail management event with `eventSource: sts.amazonaws.com` and `eventName: GetFederationToken`. Unlike `AssumeRole` operations (which log with `readOnly: true`), AWS CloudTrail logs `GetFederationToken` as a write management event (`readOnly: false`) and records `responseElements` (excluding `secretAccessKey`). Legacy global STS endpoint calls (`sts.amazonaws.com`) log in `us-east-1`, while regional STS calls (`sts.<region>.amazonaws.com`) log in the called Region. Check `errorCode` and `errorMessage` before treating an attempt as successful.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.accessKeyId` | Long-term calling IAM user and key; distinguish from the issued temporary `ASIA` key in `responseElements`. |
| `requestParameters.name`, `requestParameters.durationSeconds` | Federated-session name and requested lifetime (up to 36 hours for IAM users). |
| `requestParameters.policy`, `requestParameters.policyArns` | Restrictive session policies; compare with caller grants and resource policies. |
| `responseElements.federatedUser`, `responseElements.credentials` | Issued federated-user ARN, temporary `ASIA` access key ID, and expiration for downstream correlation. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, STS Region, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Client origin and tool context. |
| `errorCode`, `errorMessage` | Distinguish failed issuance attempts from issued sessions. |

### What to Investigate

1. Confirm the outcome and match the caller, target, and timing to an approved workflow. Review failed attempts separately.
2. Verify the caller and broker workflow, including whether the long-term key was authorized and exposed.
3. Evaluate effective access. Federated-user credentials cannot call IAM APIs through CLI/API and cannot call STS APIs except `GetCallerIdentity`, `GetScopedCredentials`, and `GetDelegatedAccessToken`; console access has different IAM behavior.
4. Correlate downstream `FederatedUser` activity (by `responseElements.credentials.accessKeyId`) and [GetSigninToken](/events/aws-getsignintoken/) workflows where evidence exists. Check session expiration and apply explicit-deny containment controls rather than relying on source-key rotation alone.

### Sample Event

**Synthetic scenario.** Draco requests a 12-hour federated session (`draco-fed`) with an inline wildcard session policy using a long-term IAM user access key (optional `requestParameters.policyArns` is omitted because only an inline `policy` was supplied). This is the default duration, not the 36-hour IAM-user maximum; the sample does not show Draco's underlying grants or any subsequent privileged action. Exact CloudTrail timestamp formatting and `sessionToken` field serialization remain unverified against a captured event; token placeholders are non-functional.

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
  "eventTime": "2026-04-15T21:21:38Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "GetFederationToken",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sts.get-federation-token",
  "requestParameters": {
    "name": "draco-fed",
    "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}",
    "durationSeconds": 43200
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIADRACOFEDSESS0666",
      "expiration": "Apr 16, 2026, 9:21:38 AM",
      "sessionToken": "<redacted-synthetic-session-token>"
    },
    "federatedUser": {
      "arn": "arn:aws:sts::555123456789:federated-user/draco-fed",
      "federatedUserId": "555123456789:draco-fed"
    },
    "packedPolicySize": 4
  },
  "requestID": "90000000-0000-4000-8000-000100111100",
  "eventID": "90000000-0000-4000-8000-000100111101",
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

- [GetFederationToken API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetFederationToken.html)
- [IAM and STS CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Disabling permissions for temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
