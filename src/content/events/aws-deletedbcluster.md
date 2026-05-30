---
title: DeleteDBCluster
description: Permanently deletes an Aurora DB cluster and optionally its automated backups.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Permanently deletes an Aurora DB cluster and optionally its automated backups.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event

**Adversarial.** Draco deletes the production Aurora MySQL cluster `phoenix-prod-aurora` with `skipFinalSnapshot: true` to make recovery as painful as possible. Pure T1485 destructive impact. Aurora cluster deletion (vs instance deletion) takes the whole cluster + storage with it.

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
  "eventTime": "2026-04-15T21:11:43Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "DeleteDBCluster",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "dBClusterIdentifier": "phoenix-prod-aurora",
    "skipFinalSnapshot": true,
    "deleteAutomatedBackups": true
  },
  "responseElements": {
    "dBClusterIdentifier": "phoenix-prod-aurora",
    "status": "deleting",
    "engine": "aurora-mysql",
    "engineVersion": "8.0.mysql_aurora.3.05.2",
    "dBClusterArn": "arn:aws:rds:us-east-1:555123456789:cluster:phoenix-prod-aurora",
    "dbClusterResourceId": "cluster-PHOENIXPROD000AURORA01",
    "storageEncrypted": true,
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001",
    "deletionProtection": false,
    "iAMDatabaseAuthenticationEnabled": false
  },
  "requestID": "90000000-0000-4000-8000-000011010110",
  "eventID": "90000000-0000-4000-8000-000011010111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "rds.us-east-1.amazonaws.com"
  }
}
```
