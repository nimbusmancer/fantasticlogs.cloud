---
title: ModifyImageAttribute
description: Changes an AMI attribute, including launch permissions for other accounts.
tactics:
  - exfiltration
techniques:
  - T1537
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Changes an AMI attribute. Launch-permission additions can share an image with specific AWS accounts, organizations, or OUs, or make eligible images public; other attribute changes (such as description) may not share data at all.

### Security Context

Unauthorized AMI sharing can support Transfer Data to Cloud Account (T1537). Approved image distribution is common. Sharing is regional and does not prove a recipient launched or copied the image. Encrypted backing snapshots require suitable KMS access; AMIs using the default AWS managed encryption key cannot be shared. The request does not reveal image contents.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: ModifyImageAttribute`. Check collection scope and retention before interpreting absent records. Launch-permission calls include `requestParameters.attributeType: "launchPermission"` alongside either structured `requestParameters.launchPermission` (`add`/`remove`) or shorthand top-level `attribute`/`operationType`/`userIds`/`userGroups` parameters—SIEM rules should handle both shapes.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.imageId`, `requestParameters.attributeType` | Regional AMI being modified and target attribute (`launchPermission`, `description`, `imdsSupport`, etc.). |
| `requestParameters.launchPermission` (or shorthand `attribute`, `operationType`, `userIds`, `userGroups`) | Inspect additions versus removals and account, organization, OU, or public-group (`all`) recipients across both structured and shorthand parameter shapes. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, recording Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures (`DryRunOperation`, access errors) and confirm resulting state. |

### What to Investigate

1. Confirm approval and inspect errors or `DryRunOperation` before treating the request as a change.
2. Compare `DescribeImageAttribute` launch permissions with the prior state and identify the actual recipient ownership.
3. Review backing snapshot encryption and required KMS access; do not assume sharing alone permits every launch or copy.
4. Correlate preceding [CreateImage](/events/aws-createimage/), [ModifyInstanceAttribute](/events/aws-modifyinstanceattribute/), and recipient launch/copy evidence where available. Review image contents separately before claiming sensitive-data exposure.

### Sample Event

**Synthetic scenario.** Draco adds external account `555666661337` to a fictional AMI's `launchPermission` using a long-term IAM user access key. Adversarial ownership, embedded secrets, usable encryption keys, and subsequent launch require separate evidence. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T22:41:09Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "ModifyImageAttribute",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.modify-image-attribute",
  "requestParameters": {
    "imageId": "ami-0123456789abcdef0",
    "attributeType": "launchPermission",
    "launchPermission": {
      "add": {
        "items": [
          {
            "userId": "555666661337"
          }
        ]
      }
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000101010100",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000101010100",
  "eventID": "90000000-0000-4000-8000-000101010101",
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

- [ModifyImageAttribute API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyImageAttribute.html)
- [AMI sharing and encryption](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sharingamis-explicit.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
