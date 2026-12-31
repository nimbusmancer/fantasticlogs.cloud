---
title: GetParameters
description: "Retrieves up to ten named Parameter Store parameters, optionally decrypting SecureString values."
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

Retrieves up to ten specified Parameter Store parameter names, optionally with version or label selectors. `withDecryption` applies to `SecureString` parameters (which also require `kms:Decrypt` IAM/key-policy authorization on the backing KMS key) and is ignored for `String` and `StringList`. The API can return valid parameters together with `InvalidParameters`; a successful request does not mean every requested name existed or was returned.

### Security Context

Unauthorized retrieval of stored credentials can match Cloud Secrets Management Stores (T1555.006). Decryption is also routine application behavior and is not proof of harvesting. Parameter names do not establish type or content. This is a named-value read, not inherently cloud-service enumeration.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ssm.amazonaws.com` and `eventName: GetParameters`. Write-only CloudTrail trails do not capture read-only management events; ensure Read or All management events are enabled on your trail or event data store. Check `errorCode` and `errorMessage`; `responseElements: null` is expected because CloudTrail omits parameter values.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.names` | Requested parameter names and any version/label selectors; verify type and historical version. |
| `requestParameters.withDecryption` | Decryption request, not evidence of malicious intent or successful decryption. |
| `userIdentity`, `userIdentity.sessionContext.ec2RoleDelivery` | Caller attribution and EC2 IMDS delivery version (`2.0` vs. `1.0`) when invoked by an instance role. |
| `responseElements` | Expected `null` in CloudTrail; parameter values and per-name `InvalidParameters` outcomes are not logged. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, SSM Region, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Client context, useful for spotting EC2 instance credentials used from an external IP. |
| `errorCode`, `errorMessage` | Distinguish denied reads (`AccessDeniedException`) from completed requests. |

### What to Investigate

1. Confirm the outcome and compare the caller, source IP, and timing with an approved workload. Review failed attempts separately.
2. When an EC2 instance role calls `GetParameters` from an external IP address, investigate potential instance-credential theft via SSRF or host compromise.
3. Resolve the requested parameter names to historical types, versions, and KMS keys, and correlate companion `kms.amazonaws.com` `Decrypt` CloudTrail events (`requestParameters.encryptionContext.PARAMETER_ARN`, logged on Read/All management trails when KMS is not excluded)—because `GetParameters` records `responseElements: null`, companion `kms:Decrypt` proves which exact `SecureString` ARNs were actually decrypted versus nonexistent (`InvalidParameters`) or plaintext `String` values. Protect returned values rather than copying them into tickets or logs.
4. Correlate subsequent use of any credentials with downstream service logs, and compare [GetSecretValue](/events/aws-getsecretvalue/) or `GetParameter`/`GetParametersByPath` activity for the same caller.

### Sample Event

**Synthetic scenario.** An EC2 instance role session (`OccamyPipelineRole` on `i-0123456789abcdef0`, delivered via IMDSv2) requests three named parameters with `withDecryption: true` from an external IP (`203.0.113.66`). `errorCode` and `errorMessage` are absent because the call succeeds, and the sample does not independently prove all three were `SecureString` or returned without `InvalidParameters`. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAOCCAMYPIPELIN0223:i-0123456789abcdef0",
    "arn": "arn:aws:sts::555123456789:assumed-role/OccamyPipelineRole/i-0123456789abcdef0",
    "accountId": "555123456789",
    "accessKeyId": "ASIAOCCAMYIMDSSESS01",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAOCCAMYPIPELIN0223",
        "arn": "arn:aws:iam::555123456789:role/OccamyPipelineRole",
        "accountId": "555123456789",
        "userName": "OccamyPipelineRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T21:09:14Z",
        "mfaAuthenticated": "false"
      },
      "ec2RoleDelivery": "2.0"
    }
  },
  "eventTime": "2026-04-15T21:34:11Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "GetParameters",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ssm.get-parameters",
  "requestParameters": {
    "names": [
      "/bowtruckle/prod/db/master-password",
      "/bowtruckle/prod/api/stripe-webhook-secret",
      "/bowtruckle/prod/oauth/google-client-secret"
    ],
    "withDecryption": true
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101000000",
  "eventID": "90000000-0000-4000-8000-000101000001",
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

- [GetParameters API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html)
- [SSM CloudTrail logging](https://docs.aws.amazon.com/systems-manager/latest/userguide/logging-using-cloudtrail.html)
- [How Parameter Store uses AWS KMS](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-encryption.html)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
