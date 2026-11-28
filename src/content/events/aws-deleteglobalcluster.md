---
title: DeleteGlobalCluster
description: "Deletes an empty Aurora global-database container after regional members are detached or deleted."
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; RDS responseElements wrapper shape awaits lab capture."
---

### Event

Deletes an empty Aurora global-database container after all primary and secondary regional DB clusters have been detached or deleted. Deleting the global container does not itself erase detached regional clusters.

### Security Context

Unauthorized deletion may cap a cross-Region data-destruction sequence (`T1485`), while routine topology cleanup produces the same event. Inspect each former member cluster separately to confirm whether it was detached or destroyed.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: rds.amazonaws.com` and `eventName: DeleteGlobalCluster`. Check `errorCode`/`errorMessage` and follow status past `deleting`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.globalClusterIdentifier` | Deleted Aurora global database identifier. |
| `responseElements.globalCluster.globalClusterMembers` | Member list in the response (empty when prerequisites are met; verify flat vs. nested shape in captured logs). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish blocked requests (non-empty members or deletion protection) from accepted deletions. |

### What to Investigate

1. Confirm the outcome and compare caller, global cluster, and timing with approved topology changes.
2. Reconstruct former regional member clusters (`RemoveFromGlobalCluster` vs. [DeleteDBCluster](/events/aws-deletedbcluster/)).
3. Inspect surviving standalone clusters and manual snapshots across all participating Regions.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) deletes `thunderbird-global-aurora` with no remaining members. Exact RDS `responseElements` nesting (`globalCluster` wrapper vs. flat) has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T21:22:55Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "DeleteGlobalCluster",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.delete-global-cluster",
  "requestParameters": {
    "globalClusterIdentifier": "thunderbird-global-aurora"
  },
  "responseElements": {
    "globalCluster": {
      "globalClusterIdentifier": "thunderbird-global-aurora",
      "globalClusterResourceId": "cluster-THUNDERB1RDGL0BAL000001",
      "globalClusterArn": "arn:aws:rds::555123456789:global-cluster:thunderbird-global-aurora",
      "status": "deleting",
      "engine": "aurora-mysql",
      "engineVersion": "8.0.mysql_aurora.3.05.2",
      "storageEncrypted": true,
      "deletionProtection": false,
      "globalClusterMembers": []
    }
  },
  "requestID": "90000000-0000-4000-8000-000011100100",
  "eventID": "90000000-0000-4000-8000-000011100101",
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

- [DeleteGlobalCluster API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteGlobalCluster.html)
- [Logging Amazon RDS API calls with CloudTrail](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
