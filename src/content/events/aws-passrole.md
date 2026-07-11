---
title: PassRole
description: Allows a principal to pass an IAM role to an AWS service, granting the service permission
  to assume that role on their behalf.
tactics:
  - privilege-escalation
  - persistence
  - stealth
techniques:
  - T1548
  - T1078.004
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Allows a principal to pass an IAM role to an AWS service, granting the service permission to assume that role on their behalf.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event

**Adversarial — privilege escalation.** Draco has `iam:PassRole` for `GraphornAdminRole` and `ec2:RunInstances`. He launches an EC2 with that role attached as the instance profile, then SSHes into the instance and uses the now-attached IMDS credentials to act as the GRAPHORN admin role — a classic IAM privesc that bypasses all the IAM-user MFA controls. T1548 + T1078.004.

**Note:** `PassRole` does not generate a standalone CloudTrail event. The authorization is evaluated as part of the **carrier API call** that consumes the role — here `RunInstances` — so that is where `iam:PassRole` activity is observed. Detection keys on the carrier event (e.g. `RunInstances` with `iamInstanceProfile` set), not on a `PassRole` event that never appears.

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
        "creationDate": "2026-04-15T21:42:08Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T23:03:11Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "RunInstances",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "instancesSet": {
      "items": [
        {
          "imageId": "ami-0occamy0base000001",
          "minCount": 1,
          "maxCount": 1
        }
      ]
    },
    "instanceType": "t3.medium",
    "iamInstanceProfile": {
      "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminInstanceProfile",
      "name": "GraphornAdminInstanceProfile"
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000101011010",
    "instancesSet": {
      "items": [
        {
          "instanceId": "i-0draco0privesc00666",
          "imageId": "ami-0occamy0base000001",
          "instanceState": {
            "code": 0,
            "name": "pending"
          },
          "instanceType": "t3.medium",
          "iamInstanceProfile": {
            "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminInstanceProfile",
            "id": "AIPAGRAPH0RNINSTPR0F"
          }
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000101011010",
  "eventID": "90000000-0000-4000-8000-000101011011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
  }
}
```
