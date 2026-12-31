---
title: DeleteDBInstance
description: "Deletes an RDS DB instance with configurable final-snapshot and backup handling."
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

Deletes an RDS DB instance. Deleting a standalone DB instance removes its storage, whereas deleting an Aurora member instance leaves cluster storage intact until `DeleteDBCluster` runs. Deletion protection can block the call. `skipFinalSnapshot: true` skips creating a final snapshot; `deleteAutomatedBackups: true` removes automated backups.

### Security Context

Unauthorized instance deletion with `skipFinalSnapshot: true` and `deleteAutomatedBackups: true` destroys production data (`T1485`) and inhibits system recovery (`T1490`). Routine decommissioning uses the same flags; check independent manual snapshots and AWS Backup vaults separately.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: rds.amazonaws.com` and `eventName: DeleteDBInstance`. Inspect `errorCode`/`errorMessage` and follow status past `deleting`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBInstanceIdentifier` | Target DB instance identifier. |
| `requestParameters.skipFinalSnapshot`, `requestParameters.finalDBSnapshotIdentifier`, `requestParameters.deleteAutomatedBackups` | Recovery-bypass flags; `skipFinalSnapshot: true` + `deleteAutomatedBackups: true` warrants high priority. |
| `responseElements.dBInstanceStatus`, `responseElements.deletionProtection`, `responseElements.dBInstanceArn` | Initial deletion state (`deleting`) and instance ARN. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish blocked requests from accepted deletions. |

### What to Investigate

1. Confirm the outcome and match the caller, DB instance, and timing with approved decommissioning tickets.
2. Check for preceding [ModifyDBInstance](/events/aws-modifydbinstance/) calls disabling `deletionProtection`.
3. Inspect remaining manual snapshots, AWS Backup recovery points, and cross-Region read replicas.
4. Correlate [DeleteDBCluster](/events/aws-deletedbcluster/) if investigating Aurora clusters.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) initiates deletion of `occamy-metadata-prod` with `skipFinalSnapshot: true` and `deleteAutomatedBackups: true`. Prior manual snapshots and independent backups are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T21:14:05Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "DeleteDBInstance",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.delete-db-instance",
  "requestParameters": {
    "dBInstanceIdentifier": "occamy-metadata-prod",
    "skipFinalSnapshot": true,
    "deleteAutomatedBackups": true
  },
  "responseElements": {
    "dBInstanceIdentifier": "occamy-metadata-prod",
    "dBInstanceClass": "db.r6g.large",
    "engine": "postgres",
    "dBInstanceStatus": "deleting",
    "masterUsername": "occamy_admin",
    "engineVersion": "15.5",
    "dBInstanceArn": "arn:aws:rds:us-east-1:555123456789:db:occamy-metadata-prod",
    "dbiResourceId": "db-OCCAMYMETADATA0PROD01",
    "deletionProtection": false,
    "storageEncrypted": true,
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001"
  },
  "requestID": "90000000-0000-4000-8000-000011011000",
  "eventID": "90000000-0000-4000-8000-000011011001",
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

- [DeleteDBInstance API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBInstance.html)
- [Deleting an RDS DB instance](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html)
- [Logging Amazon RDS API calls with CloudTrail](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
