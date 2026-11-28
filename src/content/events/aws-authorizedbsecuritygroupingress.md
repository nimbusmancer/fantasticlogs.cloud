---
title: AuthorizeDBSecurityGroupIngress
description: Authorizes ingress to an RDS DB security group through a legacy networking API.
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Historical EC2-Classic legacy API; synthetic sample, not lab-captured."
---

### Event

Adds an authorized IP range or security-group source to an RDS DB security group. This is a legacy EC2-Classic DB security-group API rather than the modern VPC security-group API (`AuthorizeSecurityGroupIngress`). Because AWS retired EC2-Classic, modern VPC RDS deployments do not use this API.

### Security Context

Unauthorized ingress expansion can weaken database network controls. Approved client onboarding is also legitimate. Database authentication and actual network reachability still matter; this request neither reads database data nor proves a connection succeeded.

`T1686.001` applies when the change deliberately impairs cloud firewall controls; the API name alone does not establish malicious intent.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: rds.amazonaws.com` and `eventName: AuthorizeDBSecurityGroupIngress`. Search regional Event history or retained management-event logs, accounting for collection scope and retention.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBSecurityGroupName` | Legacy RDS DB security group name. |
| `requestParameters.cIDRIP` | Requested source CIDR range, when supplied. |
| `responseElements.dBSecurityGroup` | Returned authorizations and their status (`authorizing` vs. `authorized`), when recorded. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection from an apparent completed request; verify actual state. |

### What to Investigate

1. Confirm the resource type and historical deployment context; for current VPC rules, search [AuthorizeSecurityGroupIngress](/events/aws-authorizesecuritygroupingress/).
2. Inspect errors and verify authorization status. An `authorizing` response is not proof of completed propagation.
3. Recover affected database associations and prior sources; compare the change with approved application access.
4. Correlate database authentication and query evidence before claiming access or collection.

### Sample Event

**Synthetic historical scenario (2021).** An IAM user (`draco`) requests `0.0.0.0/0` ingress on a legacy EC2-Classic RDS DB security group (dated to 2021, prior to EC2-Classic retirement). The `authorizing` state does not show a completed connection, and exact RDS CloudTrail field casing has not been verified against a lab capture.

```json
{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRACOMALFOYBADGY2",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRACOMALFOYEXMP5",
    "userName": "draco"
  },
  "eventTime": "2021-04-15T21:02:48Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "AuthorizeDBSecurityGroupIngress",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.1.38 Python/3.8.8 Linux/5.4.0-1045-aws exe/x86_64.ubuntu.20 prompt/off command/rds.authorize-db-security-group-ingress",
  "requestParameters": {
    "dBSecurityGroupName": "niffler-analytics-default",
    "cIDRIP": "0.0.0.0/0"
  },
  "responseElements": {
    "dBSecurityGroup": {
      "ownerId": "555123456789",
      "dBSecurityGroupName": "niffler-analytics-default",
      "dBSecurityGroupDescription": "default",
      "iPRanges": [
        {
          "status": "authorizing",
          "cIDRIP": "0.0.0.0/0"
        }
      ],
      "eC2SecurityGroups": []
    }
  },
  "requestID": "90000000-0000-4000-8000-000001110110",
  "eventID": "90000000-0000-4000-8000-000001110111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management"
}
```

### Sources

- [AuthorizeDBSecurityGroupIngress API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_AuthorizeDBSecurityGroupIngress.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
