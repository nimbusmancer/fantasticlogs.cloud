---
title: GetCallerIdentity
description: "Returns the AWS account ID, user ID, and ARN of the calling IAM principal."
tactics:
  - discovery
techniques:
  - T1087.004
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns details about the IAM user, assumed role, federated user, or root identity whose credentials signed the request (`userId`, `account`, and `arn`). `sts:GetCallerIdentity` is always permitted for valid AWS credentials — even when IAM policies explicitly deny `sts:*` — making it the standard authentication and identity check across AWS SDKs, CLI profiles, and offensive tools.

### Security Context

Almost every cloud intrusion begins with `GetCallerIdentity` right after an adversary steals long-term `AKIA` keys or temporary `ASIA` IMDS/Lambda credentials to verify whether the credentials are valid and what principal they represent (contextual T1087.004 — Cloud Account Discovery). Because legitimate SDKs, Terraform, CI/CD jobs, and operators call `GetCallerIdentity` at very high volume, alert on anomalous context rather than the API alone — such as an EC2/Lambda `AssumedRole` calling from an external IP, unusual `userAgent` strings (`Boto3`, `Kali`, `Pacu`, `TruffleHog`), or a caller never seen before.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: sts.amazonaws.com` and `eventName: GetCallerIdentity`. Write-only CloudTrail trails do not capture `GetCallerIdentity`; ensure Read or All management events are enabled. Legacy global STS calls (`sts.amazonaws.com`) log in `us-east-1` (single-Region trails outside `us-east-1` do not capture them), while regional calls (`sts.<region>.amazonaws.com`) log in the called Region.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.accessKeyId`, `userIdentity.sessionContext.ec2RoleDelivery` | Validated credential type (`IAMUser`, `AssumedRole`, `Root`), key ID, and IMDS version (`2.0` vs. `1.0`) when applicable. |
| `sourceIPAddress`, `userAgent` | High-signal triage fields for spotting stolen workload credentials or reconnaissance scanners from external IPs. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, STS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Rare on `GetCallerIdentity` because IAM policies cannot deny it and CloudTrail does not log pre-authentication failures (`InvalidClientTokenId`, `ExpiredToken`, `SignatureDoesNotMatch`); errors appear mainly for throttling or restrictive STS VPC endpoint policies. |

### What to Investigate

1. Compare `userIdentity`, `sourceIPAddress`, and `userAgent` against normal caller baselines; prioritize EC2/ECS/Lambda role sessions calling from non-AWS IP addresses.
2. Pivot forward in time on `userIdentity.accessKeyId` and `sourceIPAddress` for immediate follow-on discovery ([GetAccountAuthorizationDetails](/events/aws-getaccountauthorizationdetails/), [ListBuckets](/events/aws-listbuckets/), [ListSecrets](/events/aws-listsecrets/), [DescribeInstances](/events/aws-describeinstances/)).
3. If an `IAMUser` long-term key was probed from an unexpected origin, check public repositories, build logs, or developer endpoints for leaked credentials and rotate/deactivate via [UpdateAccessKey](/events/aws-updateaccesskey/).
4. Correlate preceding [AssumeRole](/events/aws-assumerole/), [GetSessionToken](/events/aws-getsessiontoken/), or [GetFederationToken](/events/aws-getfederationtoken/) calls when `userIdentity` is a temporary session.

### Sample Event

**Synthetic scenario.** Draco validates a long-term IAM user access key via `GetCallerIdentity` from an external IP (`203.0.113.66`). Because this sample uses an `IAMUser` long-term key and succeeds, `sessionContext.ec2RoleDelivery` (present only on EC2 `AssumedRole` sessions) and error fields are omitted. The call itself reveals identity metadata only and does not prove downstream enumeration or compromise. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T18:45:12Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "GetCallerIdentity",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sts.get-caller-identity",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000001",
  "eventID": "90000000-0000-4000-8000-000200000002",
  "readOnly": true,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [GetCallerIdentity API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
- [IAM and STS CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1087.004](https://attack.mitre.org/techniques/T1087/004/)
