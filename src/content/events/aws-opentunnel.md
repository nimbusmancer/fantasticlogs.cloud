---
title: OpenTunnel
description: "Opens a private TCP tunnel (SSH or RDP) to an EC2 instance through an EC2 Instance Connect Endpoint (EICE) without a public IP or bastion host."
tactics:
  - lateral-movement
techniques:
  - T1021.008
csp: AWS
service: AWS - EC2InstanceConnect
tags: ["AWS", "EC2InstanceConnect"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; OpenTunnel requestParameters field types await lab capture."
---

### Event

Establishes a WebSocket-backed TCP tunnel through an Amazon EC2 Instance Connect Endpoint (`instanceConnectEndpointId`) directly to a private IPv4 address (`privateIpAddress`) and port (`remotePort`, typically `22` for SSH or `3389` for RDP) inside a VPC. Unlike traditional SSH/RDP over public IPs, EICE requires no public IP, internet gateway, or jump box—making it AWS's direct network-tunnel counterpart to Azure Bastion and GCP IAP TCP Forwarding.

### Security Context

Compromised IAM identities holding `ec2-instance-connect:OpenTunnel` can pivot directly from the AWS control plane into isolated private-subnet EC2 instances (`T1021.008`), often pairing `OpenTunnel` with `SendSSHPublicKey` (for Linux) or `GetPasswordData` (for Windows) to authenticate inside the tunnel. Because CloudTrail records only the tunnel establishment (`privateIpAddress`, `remotePort`, `maxTunnelDuration`) and **never** logs interactive commands or data transferred across the tunnel, defenders must correlate `OpenTunnel` with guest OS authentication logs, VPC Flow Logs, and EDR telemetry. Legitimate engineering teams use EICE daily for zero-trust administration, so baseline expected callers, source IPs, and permitted `remotePort` values.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: ec2-instance-connect.amazonaws.com` and `eventName: OpenTunnel`. Inspect `requestParameters.instanceConnectEndpointId`, `requestParameters.privateIpAddress`, `requestParameters.remotePort`, and `requestParameters.maxTunnelDuration`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceConnectEndpointId` | EC2 Instance Connect Endpoint (`eice-...`) proxying the tunnel into the private VPC. |
| `requestParameters.privateIpAddress` | Private IPv4 address of the targeted EC2 instance inside the VPC. |
| `requestParameters.remotePort` | Target TCP port (`22` SSH, `3389` RDP, or unexpected ports if IAM conditions are overly broad). |
| `requestParameters.maxTunnelDuration` | Requested maximum tunnel lifetime in seconds (up to `3600`). |
| `userIdentity.arn` | IAM principal opening the private tunnel; check for unauthorized users or compromised developer roles. |
| `sourceIPAddress` | External client IP initiating the EICE session; correlate with `userAgent`. |

### What to Investigate

1. Resolve `requestParameters.privateIpAddress` to its EC2 instance ID, IAM instance profile, and workload sensitivity (production database, CI runner, domain controller).
2. Check for immediately preceding credential injection or alternative VM-access signals: [SendSSHPublicKey](/events/aws-sendsshpublickey/), [GetPasswordData](/events/aws-getpassworddata/), [StartSession](/events/aws-startsession/), or [SendSerialConsoleSSHPublicKey](/events/aws-sendserialconsolesshpublickey/).
3. Inspect guest OS authentication and process logs (`/var/log/auth.log`, Windows Security `4624`/`4688`, EDR) on the target instance during the tunnel window, and verify whether the instance's IAM role suddenly made anomalous CloudTrail calls (indicating IMDS credential theft).
4. Review IAM policies on `ec2-instance-connect:OpenTunnel` to ensure condition keys restrict `ec2-instance-connect:privateIpAddress`, `remotePort`, and `maxTunnelDuration`.

### Sample Event

**Synthetic scenario.** Draco opens an SSH (`remotePort: 22`) tunnel through EC2 Instance Connect Endpoint `eice-0a1b2c3d4e5f67890` to private instance IP `10.10.4.25` from an external IP via AWS CLI. Exact CloudTrail field types (`remotePort` string vs. int) remain unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:26:11Z",
  "eventSource": "ec2-instance-connect.amazonaws.com",
  "eventName": "OpenTunnel",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2-instance-connect.open-tunnel",
  "requestParameters": {
    "instanceConnectEndpointId": "eice-0a1b2c3d4e5f67890",
    "privateIpAddress": "10.10.4.25",
    "remotePort": "22",
    "maxTunnelDuration": "3600"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000300000031",
  "eventID": "90000000-0000-4000-8000-000300000032",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2-instance-connect.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon EC2 Instance Connect: Logging EC2 Instance Connect API calls with CloudTrail](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/logging-using-cloudtrail-eic.html)
- [Connect to your instances using EC2 Instance Connect Endpoint](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-using-eice.html)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
