---
title: CreateDBClusterSnapshot
description: "Creates a manual snapshot of an Amazon Aurora DB cluster or Multi-AZ DB cluster."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1213.006
  - T1578.001
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS", "Aurora", "Snapshots"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a point-in-time manual snapshot (`dBClusterSnapshotIdentifier`) of an entire Amazon Aurora DB cluster (`dBClusterIdentifier`) or RDS Multi-AZ DB cluster. Unlike `CreateDBSnapshot` (which targets standalone single-instance RDS databases), Aurora clusters require cluster-level snapshots. A manual cluster snapshot can subsequently be copied across Regions, re-encrypted with a customer-managed KMS key, shared externally via `ModifyDBClusterSnapshotAttribute`, or restored into a new cluster via `RestoreDBClusterFromSnapshot` (which inherits the source cluster's master credentials and can then be reset with a follow-on `ModifyDBCluster` call).

### Security Context

Snapshotting a production Aurora cluster bypasses database-layer authentication, SQL query auditing, and VPC security groups on the live cluster (`T1213.006`, `T1578.001`). Attackers with RDS management permissions create a manual cluster snapshot—avoiding the need to know database passwords—and then either share it to an attacker AWS account (`ModifyDBClusterSnapshotAttribute`) or restore it locally (`RestoreDBClusterFromSnapshot`, followed by `ModifyDBCluster` to reset the master password) to dump customer tables offline. Automated backups occur inside AWS service internals and do not emit manual user-initiated `CreateDBClusterSnapshot` calls; ad-hoc manual snapshots by unexpected callers are high-signal precursors to database exfiltration.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: rds.amazonaws.com` and `eventName: CreateDBClusterSnapshot`. Inspect `requestParameters.dBClusterIdentifier`, `requestParameters.dBClusterSnapshotIdentifier`, and `storageEncrypted` / `kmsKeyId` in `responseElements` (note that RDS CloudTrail events may serialize snapshot attributes flat at the top level of `responseElements` rather than nested under `responseElements.dBClusterSnapshot`; verify against a captured log in your pipeline).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBClusterIdentifier` | Production Amazon Aurora cluster being snapshotted. |
| `requestParameters.dBClusterSnapshotIdentifier` | Name of the newly created manual cluster snapshot; pivot on this ID for sharing or restore events. |
| `responseElements.storageEncrypted` / `responseElements.dBClusterSnapshot.storageEncrypted`, `kmsKeyId` | Shows whether the cluster snapshot is unencrypted (`false`, trivially shareable externally) or KMS-encrypted (`true`, inspect `kmsKeyId`). Check both flat and nested `responseElements` paths. |
| `userIdentity.arn` | IAM principal initiating the manual cluster snapshot; compare against approved DBA or release pipelines. |
| `sourceIPAddress` | Source IP issuing the API call; correlate with `userAgent`. |
| `eventTime` | Timestamp for tracking immediate follow-on `ModifyDBClusterSnapshotAttribute`, `CopyDBClusterSnapshot`, or `RestoreDBClusterFromSnapshot`. |
| `errorCode`, `errorMessage` | Distinguish `AccessDenied` or invalid-state failures from successful snapshot creation. |

### What to Investigate

1. Confirm whether the manual snapshot corresponds to a scheduled maintenance or schema-migration ticket; compare against standalone [CreateDBSnapshot](/events/aws-createdbsnapshot/) baselines.
2. Immediately search CloudTrail for the same `dBClusterSnapshotIdentifier` in [ModifyDBClusterSnapshotAttribute](/events/aws-modifydbclustersnapshotattribute/) (cross-account sharing), `CopyDBClusterSnapshot` (re-encrypting with a customer KMS key), `RestoreDBClusterFromSnapshot` (and any follow-on `ModifyDBCluster` resetting `masterUserPassword` or enabling `manageMasterUserPassword` on the restored cluster), or [StartExportTask](/events/aws-startexporttask/) (direct export to S3).
3. Check if the cluster uses the AWS-managed `aws/rds` KMS key (which cannot be shared directly) and watch for `CopyDBClusterSnapshot` re-encrypting it under a customer-managed key followed by [PutKeyPolicy](/events/aws-putkeypolicy/) or [CreateGrant](/events/aws-creategrant/).
4. Verify whether the snapshot was deleted shortly after (`DeleteDBClusterSnapshot`) to conceal staging.

### Sample Event

**Synthetic scenario.** Draco creates an unencrypted manual cluster snapshot (`snap-aurora-prod-export`) of the `prod-aurora-billing-cluster` Aurora cluster using an IAM user key. Because `storageEncrypted` is `false` and the call succeeds, `kmsKeyId`, `errorCode`, and `errorMessage` are absent. Exact CloudTrail `responseElements` nesting (flat vs. wrapped under `dBClusterSnapshot`) remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:18:44Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "CreateDBClusterSnapshot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.create-db-cluster-snapshot",
  "requestParameters": {
    "dBClusterSnapshotIdentifier": "snap-aurora-prod-export",
    "dBClusterIdentifier": "prod-aurora-billing-cluster"
  },
  "responseElements": {
    "dBClusterSnapshot": {
      "dBClusterSnapshotIdentifier": "snap-aurora-prod-export",
      "dBClusterIdentifier": "prod-aurora-billing-cluster",
      "engine": "aurora-postgresql",
      "status": "creating",
      "storageEncrypted": false,
      "dBClusterSnapshotArn": "arn:aws:rds:us-east-1:555123456789:cluster-snapshot:snap-aurora-prod-export",
      "snapshotType": "manual"
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000011",
  "eventID": "90000000-0000-4000-8000-000300000012",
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

- [Amazon RDS API: CreateDBClusterSnapshot](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBClusterSnapshot.html)
- [Logging Amazon RDS API calls with AWS CloudTrail](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
- [MITRE ATT&CK T1578.001](https://attack.mitre.org/techniques/T1578/001/)
