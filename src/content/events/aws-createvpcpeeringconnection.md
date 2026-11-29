---
title: CreateVpcPeeringConnection
description: "Requests a VPC peering connection between two AWS VPCs, potentially across different AWS accounts or Regions."
tactics:
  - defense-impairment
  - exfiltration
techniques:
  - T1599
  - T1537
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2", "VPC", "Networking"]
reviewNote: "Full audit reviewed: November 29, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; CreateVpcPeeringConnection requestParameters/responseElements serialization awaits lab capture."
---

### Event

Initiates a VPC peering connection (`ec2:CreateVpcPeeringConnection`) linking a local requester VPC (`vpcId`) to a target peer VPC (`peerVpcId`)—which may reside in another AWS account (`peerOwnerId`) and another AWS Region (`peerRegion`). Traffic begins flowing only after the peer account accepts (`AcceptVpcPeeringConnection`) and route-table entries (`CreateRoute`) are added on both sides.

### Security Context

Creating a cross-account VPC peering connection to an attacker-controlled AWS account bridges isolated private network boundaries (`T1599`) and creates a private AWS-backbone exfiltration channel (`T1537`) that completely bypasses internet gateways, NAT gateways, and perimeter egress proxies—matching Azure's `virtualNetworkPeerings/write` and GCP's `compute.networks.addPeering`. Because legitimate peering changes are rare and tightly managed via Terraform or AWS Transit Gateway, any cross-account `peerOwnerId` outside your AWS Organization is a high-fidelity alert.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateVpcPeeringConnection`. Monitor companion `AcceptVpcPeeringConnection` (when an attacker accepts an inbound request initiated from an external account!) and `CreateRoute`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.vpcId` | Local victim VPC being connected to a peer network. |
| `requestParameters.peerOwnerId` | 12-digit AWS account ID owning the peer VPC; alert immediately on accounts outside your AWS Organization. |
| `requestParameters.peerVpcId` | Target peer VPC ID (paired with `requestParameters.peerRegion`). |
| `responseElements.vpcPeeringConnection.vpcPeeringConnectionId` | Generated peering ID (`pcx-...`) for tracking subsequent `CreateRoute` entries and VPC Flow Logs. |
| `userIdentity.arn` | Principal creating the network bridge; verify against authorized network-engineering IaC roles. |
| `sourceIPAddress` | Source IP issuing the API call; correlate with `userAgent`. |

### What to Investigate

1. Check whether `requestParameters.peerOwnerId` belongs to an authorized AWS Organization account—any external account ID warrants immediate escalation.
2. Search CloudTrail for companion [CreateRoute](/events/aws-createroute/) events pointing subnet route tables at the new `pcx-...` ID, plus any `AcceptVpcPeeringConnection` events accepting unsolicited external requests.
3. Inspect security-group edits ([AuthorizeSecurityGroupIngress](/events/aws-authorizesecuritygroupingress/), [AuthorizeSecurityGroupEgress](/events/aws-authorizesecuritygroupegress/)) and VPC Flow Logs for private-CIDR transfers across the peered link.
4. Delete unauthorized peering connections (`DeleteVpcPeeringConnection`) and clean up orphaned route-table entries.

### Sample Event

**Synthetic scenario.** Draco initiates a cross-account VPC peering request from local VPC `vpc-0123456789abcdef0` to an external account (`999888777666`) VPC `vpc-0fedcba9876543210` in `us-east-1`. Exact CloudTrail serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:48:04Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateVpcPeeringConnection",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-vpc-peering-connection",
  "requestParameters": {
    "vpcId": "vpc-0123456789abcdef0",
    "peerVpcId": "vpc-0fedcba9876543210",
    "peerOwnerId": "999888777666",
    "peerRegion": "us-east-1"
  },
  "responseElements": {
    "vpcPeeringConnection": {
      "vpcPeeringConnectionId": "pcx-0a1b2c3d4e5f67890",
      "requesterVpcInfo": {
        "ownerId": "555123456789",
        "vpcId": "vpc-0123456789abcdef0"
      },
      "accepterVpcInfo": {
        "ownerId": "999888777666",
        "vpcId": "vpc-0fedcba9876543210"
      },
      "status": {
        "code": "initiating-request"
      }
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000101",
  "eventID": "90000000-0000-4000-8000-000300000102",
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

- [Amazon EC2 API: CreateVpcPeeringConnection](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpcPeeringConnection.html)
- [What is VPC peering?](https://docs.aws.amazon.com/vpc/latest/peering/what-is-vpc-peering.html)
- [MITRE ATT&CK T1599](https://attack.mitre.org/techniques/T1599/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
