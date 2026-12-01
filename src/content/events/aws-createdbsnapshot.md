---
title: CreateDBSnapshot
description: "Starts creation of a manual RDS DB instance snapshot."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1213.006
  - T1578.001
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; RDS responseElements wrapper shape awaits lab capture."
---

### Event

Creates a manual snapshot of an RDS DB instance (distinct from Aurora/DB cluster [CreateDBClusterSnapshot](/events/aws-createdbclustersnapshot/)). Creation is asynchronous; confirm availability and KMS encryption before treating the snapshot as usable. Automated RDS backups do not emit `CreateDBSnapshot` in CloudTrail.

### Security Context

Unauthorized snapshot creation can stage sensitive database collection (`T1213.006`) or create an offline copy to restore and inspect outside production database audit controls (`T1578.001`). Approved backups, upgrades, and migrations use the same API routinely. Creation alone does not share or transfer data to another account.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: rds.amazonaws.com` and `eventName: CreateDBSnapshot`. Check `errorCode`/`errorMessage` and follow subsequent snapshot state; request acceptance (`status: creating`) is not completion. Verify whether `responseElements` returns flat snapshot fields or a nested `dBSnapshot` object in your captured RDS logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBInstanceIdentifier`, `requestParameters.dBSnapshotIdentifier` | Source DB instance and requested manual snapshot identifier. |
| `responseElements.dBSnapshotArn`, `responseElements.status`, `responseElements.encrypted`, `responseElements.kmsKeyId` | Created snapshot ARN, initial status (`creating`), and KMS encryption context (verify flat vs. nested shape in captured logs). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from accepted snapshot jobs. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target DB instance, and timing with approved backup or migration workflows.
2. Resolve the source database's data classification, KMS encryption key, and expected backup schedule.
3. Follow snapshot creation to `available` and check for [RestoreDBInstanceFromDBSnapshot](/events/aws-restoredbinstancefromdbsnapshot/) into an attacker-accessible subnet or security group.
4. Correlate [ModifyDBSnapshotAttribute](/events/aws-modifydbsnapshotattribute/) and KMS key-policy changes ([PutKeyPolicy](/events/aws-putkeypolicy/)) to detect external sharing attempts.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) requests a manual snapshot of `occamy-prod-metadata` (`status: "creating"`). No external sharing, restore, or data extraction is shown. Exact RDS `responseElements` nesting (flat vs. `dBSnapshot` wrapper) has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T22:01:14Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "CreateDBSnapshot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.create-db-snapshot",
  "requestParameters": {
    "dBInstanceIdentifier": "occamy-prod-metadata",
    "dBSnapshotIdentifier": "occamy-prod-metadata-666-share"
  },
  "responseElements": {
    "dBSnapshotIdentifier": "occamy-prod-metadata-666-share",
    "dBInstanceIdentifier": "occamy-prod-metadata",
    "dBSnapshotArn": "arn:aws:rds:us-east-1:555123456789:snapshot:occamy-prod-metadata-666-share",
    "engine": "postgres",
    "engineVersion": "15.5",
    "snapshotType": "manual",
    "status": "creating",
    "port": 5432,
    "allocatedStorage": 200,
    "licenseModel": "postgresql-license",
    "masterUsername": "occamyadmin",
    "availabilityZone": "us-east-1a",
    "instanceCreateTime": "Mar 1, 2026, 9:00:00 AM",
    "percentProgress": 0,
    "encrypted": true,
    "kmsKeyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001",
    "storageType": "gp3"
  },
  "requestID": "90000000-0000-4000-8000-000010000010",
  "eventID": "90000000-0000-4000-8000-000010000011",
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

- [CreateDBSnapshot API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBSnapshot.html)
- [Logging Amazon RDS API calls with CloudTrail](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
- [MITRE ATT&CK T1578.001](https://attack.mitre.org/techniques/T1578/001/)
