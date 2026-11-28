---
title: GetPasswordData
description: "Retrieves encrypted Windows administrator password data for an EC2 instance."
tactics:
  - credential-access
techniques:
  - T1552
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Retrieves encrypted administrator-password data generated for a Windows EC2 instance. Decryption requires the private key corresponding to the launch key pair. Generation can take several minutes after launch; the API may return an empty `passwordData` value while unavailable or if password generation was disabled. Retrieval does not reset or reveal the current password in plaintext.

### Security Context

Unexpected reads can be part of credential access (contextual T1552), but routine Windows administration also uses this API. Establish availability of password data, possession of the matching private key, and successful host authentication separately.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ec2.amazonaws.com` and `eventName: GetPasswordData`. Write-only CloudTrail trails do not capture read-only management events; ensure Read or All management events are enabled on your trail or event data store. Check `errorCode` and `errorMessage`; `responseElements: null` is expected because CloudTrail omits password data.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceId` | Target Windows instance; resolve launch key pair and provisioning history. |
| `requestParameters.dryRun` | When present, a permission probe rather than retrieval. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `responseElements` | Expected `null` in CloudTrail; does not prove a nonempty password blob was returned. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied requests from completed queries. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, and timing with an approved workflow. Review failed attempts separately.
2. Confirm the target platform, launch history, and approved administrative task.
3. Establish whether encrypted data was available and whether the corresponding private key could have been accessed. Do not assume a prior secret-store read contained that key.
4. Correlate Windows authentication and network activity with [GetSecretValue](/events/aws-getsecretvalue/) only where there is an evidenced relationship.

### Sample Event

**Synthetic scenario.** Draco requests Windows password data for a fictional EC2 instance using a long-term IAM user access key. The sample shows neither decryption nor possession of the launch private key. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:48:31Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "GetPasswordData",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.get-password-data",
  "requestParameters": {
    "instanceId": "i-0fedcba9876543210"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101000010",
  "eventID": "90000000-0000-4000-8000-000101000011",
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

- [GetPasswordData API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetPasswordData.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
