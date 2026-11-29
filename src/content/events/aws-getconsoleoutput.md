---
title: GetConsoleOutput
description: "Retrieves the buffered serial console boot output for an Amazon EC2 instance."
tactics:
  - credential-access
techniques:
  - T1552
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns up to the most recent 64 KB of buffered console output from an EC2 instance (with optional `latest: true` on supported Nitro instances). Boot logs often capture cloud-init output, initialization script stdout, SSH host keys, or misconfigured application startup traces.

### Security Context

Adversaries query `GetConsoleOutput` across fleets of EC2 instances (often alongside `DescribeInstanceAttribute` for `userData`) to harvest accidentally logged credentials, bootstrap tokens, or database passwords (contextual T1552 — Unsecured Credentials). Routine boot troubleshooting also uses this API, so focus on anomalous callers, sweeps across many instances, or callers with no operational ownership of the target instances.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ec2.amazonaws.com` and `eventName: GetConsoleOutput`. Write-only CloudTrail trails do not capture read-only events; ensure Read or All management events are enabled. CloudTrail omits the returned console log buffer (`responseElements: null`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceId` | Target EC2 instance whose boot log was retrieved. |
| `requestParameters.latest` | Whether the caller requested the latest Nitro serial console output rather than cached boot output. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `UnauthorizedOperation` or `DryRunOperation` from successful retrievals. |

### What to Investigate

1. Confirm whether the caller had an approved troubleshooting task for `requestParameters.instanceId`, or whether the caller swept `GetConsoleOutput` across many instances after [DescribeInstances](/events/aws-describeinstances/).
2. Inspect the target instance's actual console output (via authorized incident-response access) to check whether cloud-init or application startup leaked plaintext secrets, API keys, or initial passwords.
3. Correlate nearby [GetPasswordData](/events/aws-getpassworddata/), `DescribeInstanceAttribute` (`userData`), and [SendSerialConsoleSSHPublicKey](/events/aws-sendserialconsolesshpublickey/) calls.
4. Rotate any credentials found in console logs and remediate verbose bootstrap scripts.

### Sample Event

**Synthetic scenario.** Draco retrieves the latest console output for `i-0123456789abcdef0` using a long-term IAM user access key. CloudTrail records `responseElements: null` and does not show whether sensitive strings appeared in the console buffer. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:46:22Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "GetConsoleOutput",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.get-console-output",
  "requestParameters": {
    "instanceId": "i-0123456789abcdef0",
    "latest": true
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000070",
  "eventID": "90000000-0000-4000-8000-000200000071",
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

- [GetConsoleOutput API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetConsoleOutput.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
