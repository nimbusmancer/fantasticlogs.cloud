---
title: DeleteRolePermissionsBoundary
description: Removes the permissions boundary from an IAM role, potentially expanding the role's
  maximum effective permissions.
tactics:
  - privilege-escalation
  - defense-impairment
techniques:
  - T1548
  - T1685
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Removes the permissions boundary from an IAM role, potentially expanding the role's maximum effective permissions.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Removing permission boundaries eliminates security guardrails, potentially granting an identity unrestricted access to cloud resources.

### Log Source

CloudTrail

### Sample Event

**Adversarial.** Draco — having previously gained `iam:*` on a developer role through a misconfigured policy — removes the permissions boundary from `OccamyPipelineRole`, lifting the cap on the role's effective permissions. The role's policies still grant broad pipeline access, but without the boundary it can now do anything those policies imply (which include `iam:PassRole` to admin roles in some setups). T1548 + T1685.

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
        "creationDate": "2026-04-15T19:02:11Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:38:11Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteRolePermissionsBoundary",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "roleName": "OccamyPipelineRole"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011110110",
  "eventID": "90000000-0000-4000-8000-000011110111",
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
