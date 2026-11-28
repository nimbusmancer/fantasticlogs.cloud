---
title: DeleteUser
description: "Deletes an IAM user after dependent credentials and associations are removed."
tactics:
  - impact
techniques:
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Documentation reviewed: September 30, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Programmatic deletion requires prior cleanup of the user’s password, access keys, signing certificates, SSH public keys, service-specific credentials, MFA associations, inline policies, managed-policy attachments, and group memberships. Remaining dependencies can produce DeleteConflict. Console workflows may handle cleanup separately.

### Security Context

Unauthorized deletion can remove legitimate access (T1531); offboarding is normal. This removes an IAM identity, not the AWS account or resources the user created. Recreating a name does not restore the original unique user identity or all references to it.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DeleteUser`. Check `errorCode` and `errorMessage`; a null response alone does not establish success or failure. Include IAM global-service events in collection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.userName` | Target user; recover its prior stable user ID and dependencies. |
| `errorCode, errorMessage` | DeleteConflict and other failures distinguish attempts from completed removal. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not a definitive attacker fingerprint. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, and timing with an approved workflow. Review failed attempts separately.
2. Validate the offboarding or response approval and confirm deletion rather than assuming all dependencies were removed.
3. Correlate [DeleteLoginProfile](/events/aws-deleteloginprofile/), [DeleteAccessKey](/events/aws-deleteaccesskey/), group removals, and policy changes. There is no mandatory single event order.
4. Assess affected operators and workloads using historical identity and resource-policy records; distinguish user deletion from data destruction.

### Sample Event

**Synthetic scenario.** Draco targets hermione for deletion. The sample does not contain the required cleanup history or prove that response activity was disrupted.

Exact CloudTrail field presence, redaction, response nesting, and timestamp formatting have not been verified against a captured event. Sensitive values are omitted; examples do not prove authentication or downstream actions.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T19:02:11Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T20:01:48Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteUser",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "userName": "hermione"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100000000",
  "eventID": "90000000-0000-4000-8000-000100000001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
  }
}
```

### Sources

- [DeleteUser API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
