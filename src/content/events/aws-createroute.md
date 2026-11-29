---
title: CreateRoute
description: "Adds a new route to an Amazon VPC route table, altering subnet traffic egress, firewall inspection paths, or VPC peering connectivity."
tactics:
  - defense-impairment
techniques:
  - T1599
  - T1686.001
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2", "VPC", "Routing"]
reviewNote: "Full audit reviewed: November 29, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a static route inside an Amazon VPC route table (`routeTableId`), directing traffic matching `destinationCidrBlock` (or `destinationIpv6CidrBlock` / `destinationPrefixListId`) toward a specified target such as an Internet Gateway (`gatewayId`), VPC peering connection (`vpcPeeringConnectionId`), NAT gateway, Transit Gateway, Gateway Load Balancer endpoint, or EC2 network interface (`networkInterfaceId`).

### Security Context

Manipulating VPC route tables (`CreateRoute` and `ReplaceRoute`) lets adversaries bypass centralized network inspection firewalls (`T1599`, `T1686.001`)—for example, inserting a more-specific CIDR route or replacing a `0.0.0.0/0` inspection-appliance route with a direct Internet Gateway or rogue VPC peering link (`pcx-...`), or redirecting private-subnet traffic through an attacker-controlled EC2 instance (`networkInterfaceId`) for man-in-the-middle interception. Because production VPC route tables are typically static after IaC provisioning, interactive `CreateRoute`/`ReplaceRoute` changes are high-signal network-tampering alerts.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateRoute` (monitor alongside `ReplaceRoute` and `DeleteRoute`). Inspect `requestParameters.routeTableId`, `requestParameters.destinationCidrBlock`, and target fields (`vpcPeeringConnectionId`, `gatewayId`, `networkInterfaceId`, `instanceId`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.routeTableId` | Modified VPC route table; resolve associated subnets to see which workloads had routing altered. |
| `requestParameters.destinationCidrBlock` | Destination IP range routed (`0.0.0.0/0` default route or specific peer/C2 subnet CIDR). |
| `requestParameters.vpcPeeringConnectionId` | Next-hop target (also watch `gatewayId`, `networkInterfaceId`, `transitGatewayId`, or `instanceId`). |
| `userIdentity.arn` | Principal altering VPC routing; verify against approved network Terraform/CloudFormation pipelines. |
| `sourceIPAddress` | Source IP issuing the route change; correlate with `userAgent`. |
| `responseElements._return` | Confirms route creation succeeded (`true`). |

### What to Investigate

1. Identify the subnets associated with `requestParameters.routeTableId` and determine whether the new route bypasses a centralized AWS Network Firewall, Transit Gateway inspection VPC, or proxy appliance.
2. Check if the next-hop target is a newly created [VPC peering connection](/events/aws-createvpcpeeringconnection/), an unexpected Internet Gateway (`igw-...`), or an EC2 ENI (`eni-...`).
3. Correlate companion firewall/logging edits: [AuthorizeSecurityGroupEgress](/events/aws-authorizesecuritygroupegress/), [CreateNetworkAclEntry](/events/aws-createnetworkaclentry/), or [DeleteFlowLogs](/events/aws-deleteflowlogs/).
4. Revert unauthorized routes (`DeleteRoute` / `ReplaceRoute`) and review VPC Flow Logs during the bypass window.

### Sample Event

**Synthetic scenario.** Draco adds a route in private route table `rtb-0123456789abcdef0` sending traffic for `10.99.0.0/16` directly over cross-account peering connection `pcx-0a1b2c3d4e5f67890`. Exact CloudTrail field serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:49:18Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateRoute",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-route",
  "requestParameters": {
    "routeTableId": "rtb-0123456789abcdef0",
    "destinationCidrBlock": "10.99.0.0/16",
    "vpcPeeringConnectionId": "pcx-0a1b2c3d4e5f67890"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000300000111",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000300000111",
  "eventID": "90000000-0000-4000-8000-000300000112",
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

### Sources

- [Amazon EC2 API: CreateRoute](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateRoute.html)
- [Configure route tables in Amazon VPC](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Route_Tables.html)
- [MITRE ATT&CK T1599](https://attack.mitre.org/techniques/T1599/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
