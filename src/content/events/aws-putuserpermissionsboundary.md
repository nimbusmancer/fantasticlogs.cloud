---
title: PutUserPermissionsBoundary
description: Sets a permissions boundary on an IAM user, limiting the maximum permissions they
  can ever be granted.
tactics:
  - privilege-escalation
techniques:
  - T1548
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Sets a permissions boundary on an IAM user, limiting the maximum permissions they can ever be granted.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.

### Log Source

CloudTrail

### Sample Event

**Adversarial.** Draco applies a *permissive* boundary `arn:aws:iam::aws:policy/AdministratorAccess` to his own user `draco` — effectively replacing whatever boundary was already in place. AWS does not require a boundary to be more restrictive than attached policies, so an adversary with `iam:PutUserPermissionsBoundary` who has the right managed-policy choices available can use this to maintain admin-equivalent access regardless of what attached policies say. Same session as the chained Draco activity.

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
  "eventTime": "2026-04-15T19:34:07Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "PutUserPermissionsBoundary",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "userName": "draco",
    "permissionsBoundary": "arn:aws:iam::aws:policy/AdministratorAccess"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110011000",
  "eventID": "90000000-0000-4000-8000-000110011001",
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
