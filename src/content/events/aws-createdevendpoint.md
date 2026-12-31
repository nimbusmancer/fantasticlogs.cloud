---
title: CreateDevEndpoint
description: "Creates a legacy AWS Glue development endpoint."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1548.005
  - T1098.004
csp: AWS
service: AWS - Glue
tags: ["AWS", "Glue"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Legacy Glue 0.9/1.0 API; sample is synthetic, not lab-captured."
---

### Event

Provisions a legacy AWS Glue development endpoint with an IAM execution role (`iam:PassRole`) and optional SSH public keys (`publicKeys` array, or legacy singular `publicKey`) and VPC network settings. Development endpoints support only Glue 0.9 and 1.0 (which reached End of Support on April 1, 2026, after console removal in March 2023), making any observed `CreateDevEndpoint` call in modern accounts a strong legacy-API anomaly; modern interactive sessions use `glue:CreateSession` (AWS Glue Interactive Sessions).

### Security Context

Unauthorized creation with `iam:PassRole` on a privileged Glue execution role (`T1548.005` — Temporary Elevated Cloud Access) and attacker-supplied SSH keys via `publicKeys` or legacy `publicKey` (`T1098.004` — SSH Authorized Keys, matching sibling `UpdateDevEndpoint`) is a classic cloud privilege-escalation and persistence path. Effective impact depends on `iam:PassRole`, the target role's trust and permissions, endpoint readiness, network reachability, and possession of the matching private key.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: glue.amazonaws.com` and `eventName: CreateDevEndpoint`. Inspect `errorCode`/`errorMessage` and follow subsequent endpoint provisioning state and role-session activity.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.endpointName`, `requestParameters.roleArn`, `requestParameters.glueVersion` | Endpoint name, passed IAM execution role, and legacy Glue runtime. |
| `requestParameters.publicKeys`, `requestParameters.publicKey`, `requestParameters.subnetId`, `requestParameters.securityGroupIds` | Supplied SSH public keys (`publicKeys` is the AWS-recommended array supporting up to 5 keys; `publicKey` is retained for backward compatibility—monitor both) and VPC network placement where specified. |
| `responseElements.status`, `responseElements.createdTimestamp` | Initial provisioning status (`PROVISIONING`) and timestamp. |
| `userIdentity`, `eventTime`, `awsRegion`, `eventID`, `requestID` | Caller/credential context, timeline, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts (`AccessDenied` on `PassRole` or unsupported Glue version) from created endpoints. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, `roleArn`, and timing with approved data-engineering work.
2. Inspect the passed role's trust policy and permissions (see [PassRole](/events/aws-passrole/)).
3. Check final endpoint status, public address/VPC reachability, and whether the supplied SSH public key belongs to an authorized user.
4. Correlate [UpdateDevEndpoint](/events/aws-updatedevendpoint/), modern Glue Interactive Session creation (`glue:CreateSession`), and downstream CloudTrail calls made as `AssumedRole` sessions of `requestParameters.roleArn`.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) requests a legacy Glue 1.0 dev endpoint with `DemiguiseInferenceRole` and a synthetic RSA key supplied via the legacy `publicKey` field (its private key was discarded; calls using `--public-keys` instead log `requestParameters.publicKeys`). Exact CloudTrail serialization of `publicKey`/`publicKeys` and `createdTimestamp` has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T22:18:42Z",
  "eventSource": "glue.amazonaws.com",
  "eventName": "CreateDevEndpoint",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/glue.create-dev-endpoint",
  "requestParameters": {
    "endpointName": "demiguise-debug-666",
    "roleArn": "arn:aws:iam::555123456789:role/DemiguiseInferenceRole",
    "publicKey": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7jKZjbz9i7H+GAYLq2AyQN2G5axXRa6g+cvoXwHE7xxfK8VdIZG9TYIfBq82PsmKqLOWDuU3sOIwpMv5HdJZNvUARdgJC12URH+5JeLYlQ61mISA7SU2CdUVe8CPiR9YezvH71+u4LIVZqg4yID4rvhfdlwc1lB7aphrLGYjNoqw7Q0lyudCip2j0x7/9LDHZ2AY5l7KEYEsVTGAEtnHCet5RRV9S7OUyw2FsL6EVwep2P19nFbur25LmepVHslHLXJJzmlmYBscs//Fn/Hrbf91XxZ9MWE6KoWpsk5IKFqpa1jGNG67dyoe4lEA/gCIVo4RiYBMfD9NWHf7GX2lb synthetic-review-example",
    "numberOfNodes": 5,
    "glueVersion": "1.0",
    "arguments": {
      "--enable-glue-datacatalog": ""
    }
  },
  "responseElements": {
    "endpointName": "demiguise-debug-666",
    "status": "PROVISIONING",
    "roleArn": "arn:aws:iam::555123456789:role/DemiguiseInferenceRole",
    "numberOfNodes": 5,
    "glueVersion": "1.0",
    "arguments": {
      "--enable-glue-datacatalog": ""
    },
    "createdTimestamp": "Apr 15, 2026, 10:18:42 PM"
  },
  "requestID": "90000000-0000-4000-8000-000010000100",
  "eventID": "90000000-0000-4000-8000-000010000101",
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

- [Operation documentation](https://docs.aws.amazon.com/glue/latest/webapi/API_CreateDevEndpoint.html)
- [Logging AWS Glue API calls with AWS CloudTrail](https://docs.aws.amazon.com/glue/latest/dg/monitor-cloudtrail.html)
- [AWS Glue development endpoints](https://docs.aws.amazon.com/glue/latest/dg/dev-endpoints.html)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
