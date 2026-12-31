---
title: GetParameter
description: "Retrieves a single AWS Systems Manager Parameter Store parameter, optionally decrypting a SecureString value."
tactics:
  - credential-access
techniques:
  - T1555.006
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Retrieves information and the stored value for a single named Parameter Store parameter (optionally specifying a version or label selector). When `withDecryption: true` is supplied for a `SecureString` parameter, SSM decrypts the value using KMS (requiring `kms:Decrypt` in the caller's IAM policy for both the default `alias/aws/ssm` key and customer-managed keys, plus KMS key-policy permission for CMKs); `withDecryption` is ignored for `String` and `StringList` parameters.

### Security Context

Unauthorized retrieval of `SecureString` credentials maps to Cloud Secrets Management Stores (T1555.006). Applications and CI/CD pipelines call `GetParameter` at high frequency during boot or deployment, so monitor for unexpected callers, external-IP EC2 instance roles, or high-rate loops reading many distinct parameter names after `DescribeParameters` discovery.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ssm.amazonaws.com` and `eventName: GetParameter`. Write-only CloudTrail trails do not capture read-only events; ensure Read or All management events are enabled. CloudTrail omits returned parameter values (`responseElements: null`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.name` | Target parameter name (and optional `:version` or `:label` selector). |
| `requestParameters.withDecryption` | Whether `SecureString` decryption was requested; verify the parameter's actual type separately. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and client context; compare against approved workloads. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, SSM Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` or `ParameterNotFound` failures from successful reads. |

### What to Investigate

1. Confirm the outcome and compare caller, parameter path, source IP, and volume with expected workload behavior.
2. Check whether `DescribeParameters` preceded a loop of `GetParameter` calls or coincided with [GetParameters](/events/aws-getparameters/), [GetParametersByPath](/events/aws-getparametersbypath/), or [GetSecretValue](/events/aws-getsecretvalue/).
3. Verify the target parameter's type (`SecureString` vs. `String`), historical version, and KMS key policy — and correlate companion `kms.amazonaws.com` `Decrypt` CloudTrail events matching `requestParameters.encryptionContext.PARAMETER_ARN` (when KMS events are not excluded from the trail) to confirm `SecureString` decryption.
4. Rotate any exposed secrets and review downstream authentication logs for unauthorized use.

### Sample Event

**Synthetic scenario.** Draco retrieves `/bowtruckle/prod/db/master-password` with `withDecryption: true` using a long-term IAM user access key. CloudTrail records `responseElements: null` and does not disclose the parameter value or confirm whether it was a `SecureString`. No error fields are shown on success; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:33:14Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "GetParameter",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ssm.get-parameter",
  "requestParameters": {
    "name": "/bowtruckle/prod/db/master-password",
    "withDecryption": true
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000050",
  "eventID": "90000000-0000-4000-8000-000200000051",
  "readOnly": true,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [GetParameter API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameter.html)
- [SSM CloudTrail logging](https://docs.aws.amazon.com/systems-manager/latest/userguide/logging-using-cloudtrail.html)
- [Parameter Store encryption and KMS](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-encryption.html)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
