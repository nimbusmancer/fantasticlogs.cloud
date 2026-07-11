---
title: DeleteSnapshot
description: Permanently deletes an EBS snapshot; any AMIs based on it must be deregistered first.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Permanently deletes an EBS snapshot; any AMIs based on it must be deregistered first.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event

**Adversarial.** Draco deletes the most recent PHOENIX backup snapshot of the prod RDS volume — a destructive impact action that takes the recovery point with it. T1485.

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
        "creationDate": "2026-04-15T19:02:11Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T21:05:14Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteSnapshot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "snapshotId": "snap-0phoenix000backup01"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000011111100",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000011111100",
  "eventID": "90000000-0000-4000-8000-000011111101",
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
