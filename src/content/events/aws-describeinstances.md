---
title: DescribeInstances
description: "Enumerates Amazon EC2 instances, metadata, network interfaces, IAM profiles, and tags in a Region."
tactics:
  - discovery
techniques:
  - T1580
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Lists EC2 instances and their configuration metadata (instance IDs, private/public IPs, VPC/subnets, security groups, attached IAM instance profiles, key-pair names, and tags) in the targeted Region, optionally scoped by `instancesSet` or `filterSet`.

### Security Context

Adversaries invoke `DescribeInstances` across multiple Regions during Cloud Infrastructure Discovery (T1580) to locate jump hosts, instances with privileged IAM roles, Windows hosts for `GetPasswordData`, or targets for SSM `SendCommand` / `StartSession` and `ModifyInstanceAttribute`. Because monitoring agents, Auto Scaling integrations, and console users generate very high `DescribeInstances` volume, focus detections on multi-Region enumeration sweeps by a single principal or first-time callers from unusual IPs.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ec2.amazonaws.com` and `eventName: DescribeInstances`. Write-only CloudTrail trails do not capture read-only events; ensure Read or All management events are enabled across all Regions.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instancesSet`, `requestParameters.filterSet` | Whether the query targeted specific instances or swept the entire Region (`empty` objects). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; watch for external IPs, scripted SDK sweeps, or workload roles suddenly inventorying EC2. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region (correlate rapid multi-Region sweeps), account, and correlation IDs. |
| `errorCode`, `errorMessage` | Distinguish `UnauthorizedOperation` probes from successful inventory enumeration. |

### What to Investigate

1. Check whether `userIdentity` invoked `DescribeInstances` across many AWS Regions in a short burst (classic automated recon pattern).
2. Correlate immediately following EC2/SSM actions on discovered instances: [SendCommand](/events/aws-sendcommand/), [StartSession](/events/aws-startsession/), [SendSSHPublicKey](/events/aws-sendsshpublickey/), [GetConsoleOutput](/events/aws-getconsoleoutput/), [GetPasswordData](/events/aws-getpassworddata/), or [ModifyInstanceMetadataOptions](/events/aws-modifyinstancemetadataoptions/).
3. Compare with other concurrent discovery calls ([GetCallerIdentity](/events/aws-getcalleridentity/), [GetAccountAuthorizationDetails](/events/aws-getaccountauthorizationdetails/), [ListBuckets](/events/aws-listbuckets/)).
4. Verify whether the caller legitimately requires `ec2:DescribeInstances`.

### Sample Event

**Synthetic scenario.** Draco enumerates all EC2 instances in `us-east-1` with no instance-ID or tag filters using a long-term IAM user access key. CloudTrail records `responseElements: null` for read-only EC2 `Describe*` calls. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T18:49:11Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DescribeInstances",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.describe-instances",
  "requestParameters": {
    "instancesSet": {},
    "filterSet": {}
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000040",
  "eventID": "90000000-0000-4000-8000-000200000041",
  "readOnly": true,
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

- [DescribeInstances API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1580](https://attack.mitre.org/techniques/T1580/)
