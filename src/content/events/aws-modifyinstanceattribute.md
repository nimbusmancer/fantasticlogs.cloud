---
title: ModifyInstanceAttribute
description: Changes a supported EC2 instance attribute, including user data or security groups.
tactics:
  - defense-impairment
  - execution
techniques:
  - T1578
  - T1059
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; userData redaction encoding requires lab capture."
---

### Event

Changes an EC2 instance attribute. Interpret the supplied attribute rather than treating every call as execution. Different attributes have different prerequisites; updating `userData` requires a stopped instance.

### Security Context

Unauthorized compute changes may impair defenses (T1578). User-data changes can support script execution (T1059), but execution requires separate evidence. On Linux, user-data scripts normally run only at initial launch unless cloud-init is explicitly configured (such as via multipart MIME `cloud-boothook` or `scripts-per-boot`) to run on subsequent boots. Approved sizing, networking, and bootstrap maintenance are common.

### Log Source

CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: ModifyInstanceAttribute`. Search regional Event history or retained management-event logs, accounting for collection scope and retention. For APIs supporting dry runs, `DryRunOperation` reports sufficient permissions without making the change.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.instanceId` | Affected EC2 instance. |
| `requestParameters.userData`, `requestParameters.attribute`, `requestParameters.groupSet` | Examples of changed attributes; inspect the actual attribute present. Note that calls using `--attribute userData --value <base64>` log `requestParameters.attribute: "userData"` (with payload redacted) and omit `requestParameters.userData`—SIEM rules must match both forms. |
| `requestParameters.userData` / `requestParameters.userData.value` | CloudTrail redacts user data (as either a scalar `"<sensitiveDataRemoved>"` string or nested `{ "value": ... }`); a placeholder is not evidence of payload contents. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the account, regional context, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection from an apparent completed request; verify actual state. |

### What to Investigate

1. Confirm approval and inspect errors or dry-run status. Identify the actual attribute changed and compare prior/current state.
2. For `userData`, verify nearby `StopInstances` / `StartInstances` activity and retrieve the current user data via `DescribeInstanceAttribute` (through approved IR tooling) without guessing payload contents from redacted CloudTrail fields.
3. Check cloud-init / EC2Launch configuration and host logs to establish whether changed user data executed on boot.
4. Correlate lifecycle and network changes, including [AuthorizeSecurityGroupIngress](/events/aws-authorizesecuritygroupingress/), before drawing conclusions about persistence or access.

### Sample Event

**Synthetic scenario.** Draco updates `userData` on a fictional EC2 instance using a long-term IAM user access key via `--user-data` (calls using `--attribute userData --value` instead log `requestParameters.attribute: "userData"` without a `userData` key, and `--user-data` may log a scalar redacted string rather than `{ "value": ... }`). The displayed value is an illustrative redaction placeholder (`<sensitiveDataRemoved>`); no SSH-key payload, reverse shell, or automatic execution on restart can be inferred from it. Exact CloudTrail `userData` redaction marker and nesting remain unverified against a captured event.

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
  "eventTime": "2026-04-15T22:48:51Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "ModifyInstanceAttribute",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.modify-instance-attribute",
  "requestParameters": {
    "instanceId": "i-0123456789abcdef0",
    "userData": {
      "value": "<sensitiveDataRemoved>"
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000101010110",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000101010110",
  "eventID": "90000000-0000-4000-8000-000101010111",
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

- [ModifyInstanceAttribute API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceAttribute.html)
- [Run commands when you launch an EC2 instance with user data](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1578](https://attack.mitre.org/techniques/T1578/)
- [MITRE ATT&CK T1059](https://attack.mitre.org/techniques/T1059/)
