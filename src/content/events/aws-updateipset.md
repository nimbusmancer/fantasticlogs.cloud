---
title: UpdateIPSet
description: Updates a GuardDuty trusted IP list configuration and activation request.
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

Updates the specified GuardDuty trusted IP list, including its S3 location, name, or activation setting. The request does not contain the IP list entries themselves; a name-only change is not evidence that trusted addresses changed.

### Security Context

Unauthorized trusted-IP-list changes can suppress GuardDuty findings originating from attacker infrastructure (T1685); approved infrastructure changes can also explain them. Trusted IP lists suppress CloudTrail and VPC Flow Logs findings, not Route 53 Resolver DNS findings, and apply to publicly routable IPv4 addresses. Note that GuardDuty now recommends Trusted Entity Lists (`guardduty:CreateTrustedEntitySet` / `UpdateTrustedEntitySet`), which suppress both IPv4 and domain/DNS findings; monitor both legacy IP sets and Trusted Entity Sets. Updating the underlying S3 file requires reactivation; do not assume a periodic sync has loaded edits automatically.

The T1685 mapping applies to deliberate defensive impairment; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: guardduty.amazonaws.com` and `eventName: UpdateIPSet`. Search regional Event history or your retained management-event collection; collection scope and retention determine the available evidence.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.detectorId`, `requestParameters.ipSetId` | Identify the regional detector and trusted IP list. |
| `requestParameters.location`, `requestParameters.activate` | Compare requested S3 list location and activation setting with prior state. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and correlate with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check rejection before inferring a completed change; `null` `responseElements` alone is not proof of success. |

### What to Investigate

1. Confirm the change owner and inspect request errors. Use `GetIPSet` to verify the stored location and `ACTIVE` status.
2. Preserve the referenced S3 object version and diff its CIDR entries against the approved egress list; check for attacker-controlled IPs or overly broad CIDRs.
3. Check administrator/member scope (changes in the administrator account apply to member accounts) and establish when the list became `ACTIVE`.
4. Correlate with [CreateIPSet](/events/aws-createipset/), GuardDuty's newer Trusted Entity List APIs (`CreateTrustedEntitySet` / `UpdateTrustedEntitySet`), and S3 `PutObject` calls on the backing bucket—noting that `s3:PutObject` is an opt-in CloudTrail Data Event (`managementEvent: false`) absent from Event history and default management-only trails, so inspect S3 Object Versioning or S3 Server Access Logs if S3 Data Events (`AWS::S3::Object`) are not enabled on that bucket—and verify the restored approved list.

### Sample Event

**Synthetic scenario.** Draco updates a GuardDuty trusted IP list location and sets `activate: true` using a long-term IAM user access key. The list contents and completed activation are not shown. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:50:09Z",
  "eventSource": "guardduty.amazonaws.com",
  "eventName": "UpdateIPSet",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/guardduty.update-ip-set",
  "requestParameters": {
    "detectorId": "0123456789abcdef0123456789abcdef",
    "ipSetId": "abcdef0123456789abcdef0123456789",
    "name": "corp-egress",
    "location": "https://s3.amazonaws.com/example-guardduty-lists/corp-egress.txt",
    "activate": true
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000111001110",
  "eventID": "90000000-0000-4000-8000-000111001111",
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

- [UpdateIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateIPSet.html)
- [UpdateTrustedEntitySet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateTrustedEntitySet.html)
- [Working with trusted IP lists](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html)
- [GetIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetIPSet.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
