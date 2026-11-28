---
title: ModifyDBInstance
description: "Modifies RDS DB instance settings, subject to parameter-specific application rules."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Changes requested RDS DB instance settings such as network associations, sizing, master credentials, and backup behavior. `ApplyImmediately` requests immediate application of eligible changes, but timing and reboot effects depend on the parameter and pending modifications. `PubliclyAccessible` does not independently grant network or database access without public routing and permissive security-group rules. Existing storage encryption cannot simply be disabled through this API.

### Security Context

Unauthorized network exposure or firewall changes can weaken cloud firewall controls (contextual T1686.001). Ordinary maintenance uses the same broad API. A security-group ID does not disclose its rules; neither this event nor `publiclyAccessible: true` proves data collection or cross-account transfer.

### Log Source

CloudTrail management event with `eventSource: rds.amazonaws.com` and `eventName: ModifyDBInstance`. Check `errorCode`, `errorMessage`, and resulting DB instance state; a `modifying` status does not confirm completed application.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBInstanceIdentifier` | Target DB instance and deployment type. |
| `requestParameters.publiclyAccessible`, `requestParameters.vpcSecurityGroupIds`, `requestParameters.applyImmediately` | Requested exposure, firewall association, and application timing; inspect actual security-group rules separately. |
| `responseElements.dBInstanceStatus` | `modifying` indicates request acceptance, not completed application. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, RDS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected modification attempts from accepted changes. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target, and timing with approved maintenance.
2. Compare requested changes (including `masterUserPassword`, `publiclyAccessible`, `vpcSecurityGroupIds`, `backupRetentionPeriod`, or `deletionProtection`) against prior configuration.
3. Verify actual VPC routes, subnet internet gateway routing, security-group rules, endpoint reachability, and database authentication after application.
4. Correlate database authentication/query logs, [AuthorizeSecurityGroupIngress](/events/aws-authorizesecuritygroupingress/), and [GetSecretValue](/events/aws-getsecretvalue/) only when linked evidence supports it.

### Sample Event

**Synthetic scenario.** Draco sets `publiclyAccessible: true` and attaches a security group to `bowtruckle-prod-db` with `applyImmediately: true` using a long-term IAM user access key. The sample does not show `0.0.0.0/0` rules, a stolen password, or a successful connection. Exact CloudTrail field presence and RDS response casing remain unverified against a captured event.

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
  "eventTime": "2026-04-15T22:25:31Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "ModifyDBInstance",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.modify-db-instance",
  "requestParameters": {
    "dBInstanceIdentifier": "bowtruckle-prod-db",
    "publiclyAccessible": true,
    "vpcSecurityGroupIds": [
      "sg-0123456789abcdef0"
    ],
    "applyImmediately": true
  },
  "responseElements": {
    "dBInstanceIdentifier": "bowtruckle-prod-db",
    "dBInstanceClass": "db.r5.4xlarge",
    "engine": "postgres",
    "dBInstanceStatus": "modifying",
    "masterUsername": "bowtruckle_admin",
    "endpoint": {
      "address": "bowtruckle-prod-db.cabcdef12345.us-east-1.rds.amazonaws.com",
      "port": 5432,
      "hostedZoneId": "Z2R2ITUGPM61AM"
    },
    "publiclyAccessible": true,
    "vpcSecurityGroups": [
      {
        "vpcSecurityGroupId": "sg-0123456789abcdef0",
        "status": "active"
      }
    ]
  },
  "requestID": "90000000-0000-4000-8000-000101010000",
  "eventID": "90000000-0000-4000-8000-000101010001",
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

- [ModifyDBInstance API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html)
- [Encrypting Amazon RDS resources](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html)
- [RDS CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
