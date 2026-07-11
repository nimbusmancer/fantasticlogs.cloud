---
title: DeleteAccessKey
description: Permanently deletes an IAM user's access key, revoking the associated programmatic
  access credentials.
tactics:
  - impact
techniques:
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Permanently deletes an IAM user's access key, revoking the associated programmatic access credentials.

### Security Context

- Deleting an access key revokes the programmatic credentials tied to it. Routinely this is credential rotation; adversarially it is used to lock a legitimate operator or defender out of their own account (account access removal).
- Because the key is destroyed rather than disabled, any automation still authenticating with it fails immediately — the impact is on availability of access, not on stored data.

### Log Source

CloudTrail

### Sample Event

**Legitimate.** Hermione (IAM admin) rotates Ron's old OCCAMY pipeline access key after a planned key rotation — Ron has already been issued a new key, and Hermione removes the old one. This is the legitimate framing of the API. The adversarial flip would be Draco deleting a defender's keys to lock them out (T1531) — flagged in notes.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERM10NE000ADM1N",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "ASIAHERM10NEEXAMPLE1",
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
  "userAgent": "aws-cli/2.15.30 Python/3.11.6 Linux/5.15.0-1052-aws exe/x86_64.ubuntu.22 prompt/off command/iam.delete-access-key",
  "requestParameters": {
    "userName": "ron",
    "accessKeyId": "AKIAR0NWEA5LEYEXAMP2"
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
