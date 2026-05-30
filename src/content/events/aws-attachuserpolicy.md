---
title: AttachUserPolicy
description: Attaches a managed IAM policy directly to an IAM user, granting them the permissions
  defined in that policy.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Attaches a managed IAM policy directly to an IAM user, granting them the permissions defined in that policy.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.

### Log Source

CloudTrail

### Sample Event

Draco — having compromised a session via leaked credentials — abuses `iam:AttachUserPolicy` to attach `AdministratorAccess` directly to his own IAM user, giving himself persistent admin even after the original credential is rotated. Same-user privesc (`userIdentity.userName == requestParameters.userName`) is the cleanest demo of T1098.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T18:51:02Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:14:48Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AttachUserPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "userName": "draco",
    "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000000000011",
  "eventID": "90000000-0000-4000-8000-000000000100",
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
