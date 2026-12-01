---
title: RestoreDBInstanceFromDBSnapshot
description: "Creates a new RDS DB instance from a snapshot."
tactics:
  - collection
techniques:
  - T1213.006
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Restores a DB snapshot into a new RDS DB instance rather than overwriting the source database. The restored state reflects the snapshot creation time, not necessarily current production data. A shared encrypted snapshot requires a local copy before restoration. Setting `publiclyAccessible: true` does not independently supply internet routing, permissive security groups, or database credentials.

### Security Context

An unauthorized restore can stage cloud database collection (contextual `T1213.006`) — for example, restoring a production snapshot into a sandbox subnet with weaker network rules or resetting the master password afterward. Disaster recovery and testing commonly restore snapshots. A `creating` response is not an available database, and a different subnet-group name does not establish a different VPC or bypassed controls.

### Log Source

AWS CloudTrail management event with `eventSource: rds.amazonaws.com` and `eventName: RestoreDBInstanceFromDBSnapshot`. Check `errorCode`, `errorMessage`, and subsequent DB instance state; request acceptance (`creating`) is not completion.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBSnapshotIdentifier`, `requestParameters.dBInstanceIdentifier` | Source DB snapshot and new destination DB instance identifier. |
| `requestParameters.publiclyAccessible`, `requestParameters.vpcSecurityGroupIds`, `requestParameters.dBSubnetGroupName` | Requested network exposure and placement; inspect actual security-group rules and subnet routes. |
| `responseElements` | Initial status (`creating`), encryption settings, and `dbInstanceArn`; verify final configuration. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, RDS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected restore attempts from initiated restores. |

### What to Investigate

1. Confirm the operation outcome and compare caller, source snapshot, and timing with the approved workflow. Review failed attempts separately.
2. Verify snapshot ownership, creation time, encryption/KMS access, and restore authorization.
3. Follow the restored instance to `available` and inspect its actual VPC, routes, security groups, and any subsequent [ModifyDBInstance](/events/aws-modifydbinstance/) master-password reset.
4. Correlate database connections/queries and preceding [CreateDBSnapshot](/events/aws-createdbsnapshot/) or [ModifyDBSnapshotAttribute](/events/aws-modifydbsnapshotattribute/) activity before claiming extraction.

### Sample Event

**Synthetic scenario.** Draco initiates a restore of `phoenix-prod-db-snapshot-2026-04-12` with `publiclyAccessible: true` in `default-sandbox` using a long-term IAM user access key. The response is `creating`; neither the subnet group's VPC nor the security group's rules or a successful login are shown. Exact CloudTrail field presence and RDS response casing remain unverified against a captured event.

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
  "eventTime": "2026-04-15T19:53:14Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "RestoreDBInstanceFromDBSnapshot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.restore-db-instance-from-db-snapshot",
  "requestParameters": {
    "dBInstanceIdentifier": "phoenix-prod-db-restored-temp",
    "dBSnapshotIdentifier": "phoenix-prod-db-snapshot-2026-04-12",
    "dBInstanceClass": "db.r6g.large",
    "publiclyAccessible": true,
    "vpcSecurityGroupIds": [
      "sg-0123456789abcdef0"
    ],
    "dBSubnetGroupName": "default-sandbox"
  },
  "responseElements": {
    "dBInstanceIdentifier": "phoenix-prod-db-restored-temp",
    "dBInstanceClass": "db.r6g.large",
    "engine": "postgres",
    "dBInstanceStatus": "creating",
    "masterUsername": "occamy_admin",
    "allocatedStorage": 200,
    "preferredBackupWindow": "07:00-08:00",
    "backupRetentionPeriod": 0,
    "vpcSecurityGroups": [
      {
        "vpcSecurityGroupId": "sg-0123456789abcdef0",
        "status": "active"
      }
    ],
    "publiclyAccessible": true,
    "storageType": "gp3",
    "storageEncrypted": true,
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001",
    "dbInstanceArn": "arn:aws:rds:us-east-1:555123456789:db:phoenix-prod-db-restored-temp"
  },
  "requestID": "90000000-0000-4000-8000-000110100000",
  "eventID": "90000000-0000-4000-8000-000110100001",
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

- [RestoreDBInstanceFromDBSnapshot API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBInstanceFromDBSnapshot.html)
- [Sharing a DB snapshot](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html)
- [RDS CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
