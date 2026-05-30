---
title: GetSessionToken
description: Returns temporary credentials for an IAM user, typically used to satisfy an MFA requirement
  for subsequent API calls.
tactics:
  - credential-access
  - privilege-escalation
techniques:
  - T1078.004
  - T1528
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
---

### Event

Returns temporary credentials for an IAM user, typically used to satisfy an MFA requirement for subsequent API calls.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.

### Log Source

CloudTrail

### Sample Event

**Legitimate — MFA-protected programmatic access.** Hermione (IAM admin) calls `sts:GetSessionToken` with her YubiKey TOTP code to obtain MFA-elevated short-term credentials so she can run a privileged IAM task that requires `aws:MultiFactorAuthPresent`. Defaulted to legitimate to balance the shard's narrative — `GetSessionToken` is most commonly seen as benign MFA-elevation traffic; the adversarial signal is when it appears from a non-corporate IP or with no `serialNumber`.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERM10NE000ADM1N",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "AKIAHERM10NEEXAMPLE1",
    "userName": "hermione"
  },
  "eventTime": "2026-04-15T14:11:09Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "GetSessionToken",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.6 Linux/5.15.0-1052-aws exe/x86_64.ubuntu.22 prompt/off command/sts.get-session-token",
  "requestParameters": {
    "serialNumber": "arn:aws:iam::555123456789:mfa/hermione-yubikey",
    "durationSeconds": 43200
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIAHERM10NEMFASESS001",
      "expiration": "Apr 16, 2026, 2:11:09 AM",
      "sessionToken": "<encoded session token blob>"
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
