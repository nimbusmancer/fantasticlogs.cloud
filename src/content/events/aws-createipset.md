---
title: CreateIPSet
description: Creates a GuardDuty trusted IP list and optionally requests activation.
tactics:
  - defense-impairment
techniques:
  - T1685
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`CreateIPSet` creates a trusted IP list for a GuardDuty detector using a file stored in S3 (distinct from a threat IP list). `activate: true` requests activation; the creation response alone does not confirm the list has reached `ACTIVE` status.

### Security Context

An unauthorized trusted IP list can suppress GuardDuty detections for attacker-controlled infrastructure (`T1685`), while legitimate corporate scanner allowlists produce the same event.

Trusted IP lists apply to CloudTrail and VPC Flow Logs findings—not Route 53 Resolver DNS findings—and accept publicly routable IPv4 addresses. Note that AWS GuardDuty now recommends Trusted Entity Lists (`guardduty:CreateTrustedEntitySet` / `UpdateTrustedEntitySet`), which suppress both IPv4 and domain/Route 53 DNS findings; monitor both legacy IP sets and Trusted Entity Sets. In multi-account setups, administrator-managed trusted lists apply to member accounts as well.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: guardduty.amazonaws.com` and `eventName: CreateIPSet`. This record shows the S3 location, not the file contents—inspect the S3 object (and its version history) separately.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.detectorId`, `awsRegion` | Identify the regional GuardDuty detector. |
| `requestParameters.location`, `requestParameters.format` | Locate and parse the referenced S3 IP-list file. |
| `requestParameters.activate` | Whether activation was requested (not confirmation of `ACTIVE` status). |
| `responseElements.ipSetId` | Pivot to `GetIPSet` for current status and configuration. |
| `userIdentity`, `recipientAccountId`, `eventTime`, `eventID`, `requestID` | Attribute creation and correlate related activity. |
| `errorCode`, `errorMessage` | Identify rejected requests before investigating activation. |

### What to Investigate

1. Confirm approval, caller permissions, and administrator/member relationships. Inspect request errors and the returned `ipSetId`.
2. Call `GetIPSet` to verify status (`ACTIVATING` or `ERROR` is not `ACTIVE`).
3. Retrieve the S3 object (and version at activation time) to review actual IP/CIDR entries rather than inferring contents from the filename or caller IP.
4. Correlate with [UpdateIPSet](/events/aws-updateipset/), [CreateFilter](/events/aws-createfilter/), and GuardDuty's newer Trusted Entity List APIs (`CreateTrustedEntitySet` / `UpdateTrustedEntitySet`).

### Sample Event

**Synthetic impairment scenario.** An IAM user (`draco`) creates and requests activation of a trusted IP list pointing to an illustrative S3 file. Its contents and final `ACTIVE` state are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T23:09:51Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "CreateIPSet",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.create-ip-set",
  "requestParameters": {
    "detectorId": "60000000000040008000001010011010",
    "name": "trusted-internal-scanners",
    "format": "TXT",
    "location": "https://s3.amazonaws.com/example-guardduty-lists/trusted-ips.txt",
    "activate": true
  },
  "responseElements": {
    "ipSetId": "60000000000040008000001010011011"
  },
  "requestID": "90000000-0000-4000-8000-000010001100",
  "eventID": "90000000-0000-4000-8000-000010001101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "guardduty.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [CreateIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateIPSet.html)
- [CreateTrustedEntitySet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateTrustedEntitySet.html)
- [GetIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetIPSet.html)
- [List scope and activation behavior](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
