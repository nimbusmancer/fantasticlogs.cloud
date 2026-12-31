---
title: DeleteDBCluster
description: "Deletes an RDS DB cluster with configurable final-snapshot and backup handling."
tactics:
  - impact
techniques:
  - T1485
  - T1490
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes an Aurora or Multi-AZ RDS DB cluster. Deletion protection and remaining member instances can block the request. `skipFinalSnapshot: true` omits creating a final cluster snapshot; `deleteAutomatedBackups: true` removes automated backups (existing manual snapshots and AWS Backup vaults remain separate).

### Security Context

Unauthorized cluster deletion with `skipFinalSnapshot: true` and `deleteAutomatedBackups: true` destroys production data (`T1485`) and inhibits system recovery (`T1490`). Routine decommissioning uses the same API; check independent manual snapshots and cross-Region backups before assessing irrecoverable loss.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: rds.amazonaws.com` and `eventName: DeleteDBCluster`. Inspect `errorCode`/`errorMessage` and follow cluster status past `deleting`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBClusterIdentifier` | Target DB cluster identifier. |
| `requestParameters.skipFinalSnapshot`, `requestParameters.finalDBSnapshotIdentifier`, `requestParameters.deleteAutomatedBackups` | Recovery-bypass flags; `skipFinalSnapshot: true` + `deleteAutomatedBackups: true` warrants high priority. |
| `responseElements.status`, `responseElements.deletionProtection`, `responseElements.dBClusterArn` | Initial deletion state (`deleting`) and cluster ARN. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish blocked requests (e.g., deletion protection enabled) from accepted deletions. |

### What to Investigate

1. Confirm the outcome and compare caller, cluster, and timing with approved decommissioning tickets.
2. Check for preceding `ModifyDBCluster` calls that disabled `deletionProtection`.
3. Inspect remaining manual cluster snapshots, AWS Backup recovery points, and cross-Region replicas.
4. Correlate [DeleteDBInstance](/events/aws-deletedbinstance/) and [DeleteGlobalCluster](/events/aws-deleteglobalcluster/).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) initiates deletion of `phoenix-prod-aurora` with `skipFinalSnapshot: true` and `deleteAutomatedBackups: true`. Prior manual snapshots and independent backups are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T21:11:43Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "DeleteDBCluster",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.delete-db-cluster",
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

### Sources

- [DeleteDBCluster API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBCluster.html)
- [Deleting an Aurora DB cluster](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_DeleteCluster.html)
- [Logging Amazon RDS API calls with CloudTrail](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
