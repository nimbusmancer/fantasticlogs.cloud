---
title: UpdateDevEndpoint
description: "Changes a Glue development endpoint's SSH public keys, arguments, or libraries."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.004
csp: AWS
service: AWS - Glue
tags: ["AWS", "Glue"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Updates an existing AWS Glue development endpoint, including adding or removing SSH public keys (`addPublicKeys`, `deletePublicKeys`, `publicKey`) and modifying custom libraries or arguments. AWS deprecated Glue development endpoints in favor of Glue Interactive Sessions (Management Console support was removed on March 31, 2023, and legacy Glue 0.9/1.0 runtimes reached End of Support on April 1, 2026), making any observed `UpdateDevEndpoint` activity in modern accounts a high-signal anomaly. This API does not change the endpoint's IAM execution role. A submitted update does not prove a new SSH connection or that a library was loaded.

### Security Context

Unauthorized SSH public-key addition to an existing Glue development endpoint is a well-known AWS privilege-escalation and persistence path (T1098.004 — SSH Authorized Keys) that allows SSH access to an endpoint running under a higher-privileged Glue IAM role. Approved key rotation uses the same operation. Using the key requires its matching private key, network reachability to the endpoint, and a ready endpoint state; the endpoint's IAM role bounds subsequent AWS API access.

### Log Source

CloudTrail management event with `eventSource: glue.amazonaws.com` and `eventName: UpdateDevEndpoint`. Inspect `errorCode`, `errorMessage`, and follow-up endpoint state; `responseElements: null` does not alone establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.endpointName` | Target Glue development endpoint; resolve its attached IAM role and VPC/public network settings. |
| `requestParameters.addPublicKeys`, `requestParameters.deletePublicKeys`, `requestParameters.publicKey` | SSH public-key additions, removals, or replacement; compare key fingerprints. |
| `requestParameters.customLibraries`, `requestParameters.updateEtlLibraries`, `requestParameters.addArguments`, `requestParameters.deleteArguments` | Library or runtime argument updates when supplied. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Glue Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected updates from accepted endpoint changes. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, endpoint, and timing with approved development workflows.
2. Compare prior and added SSH public keys against approved key owners and inspect the endpoint's IAM role (`GetDevEndpoint`).
3. Verify network exposure (public endpoint address vs. private VPC security groups) and VPC Flow Logs for SSH connections.
4. Correlate subsequent CloudTrail API calls performed by the Glue development endpoint's IAM execution role (`AssumedRole`).

### Sample Event

**Synthetic scenario.** Draco adds an illustrative RSA public key to `demiguise-glue-dev` using a long-term IAM user access key. The sample does not demonstrate an SSH login, library execution, or changed role. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:32:08Z",
  "eventSource": "glue.amazonaws.com",
  "eventName": "UpdateDevEndpoint",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/glue.update-dev-endpoint",
  "requestParameters": {
    "endpointName": "demiguise-glue-dev",
    "addPublicKeys": [
      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7jKZjbz9i7H+GAYLq2AyQN2G5axXRa6g+cvoXwHE7xxfK8VdIZG9TYIfBq82PsmKqLOWDuU3sOIwpMv5HdJZNvUARdgJC12URH+5JeLYlQ61mISA7SU2CdUVe8CPiR9YezvH71+u4LIVZqg4yID4rvhfdlwc1lB7aphrLGYjNoqw7Q0lyudCip2j0x7/9LDHZ2AY5l7KEYEsVTGAEtnHCet5RRV9S7OUyw2FsL6EVwep2P19nFbur25LmepVHslHLXJJzmlmYBscs//Fn/Hrbf91XxZ9MWE6KoWpsk5IKFqpa1jGNG67dyoe4lEA/gCIVo4RiYBMfD9NWHf7GX2lb synthetic-review-example"
    ]
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000111000110",
  "eventID": "90000000-0000-4000-8000-000111000111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "glue.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [UpdateDevEndpoint API](https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateDevEndpoint.html)
- [AWS Glue development endpoints](https://docs.aws.amazon.com/glue/latest/dg/dev-endpoints.html)
- [AWS Glue CloudTrail logging](https://docs.aws.amazon.com/glue/latest/dg/monitor-cloudtrail.html)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
