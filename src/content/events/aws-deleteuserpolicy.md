---
title: DeleteUserPolicy
description: Deletes a named inline permissions policy from an IAM user.
tactics:
  - privilege-escalation
  - persistence
  - impact
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Deletes an inline policy embedded in the target user. Managed policies, group policies, and other applicable controls are separate. The request does not reveal the deleted policy's statements.

### Security Context

Unauthorized removal of a restrictive explicit-deny policy may expand effective permissions (`T1098` — Account Manipulation), whereas deleting an allowing inline policy can strip legitimate user access (`T1531` — Account Access Removal). Approved maintenance can look the same. For MFA conditions, `aws:MultiFactorAuthPresent` is absent in long-term access-key requests. A `Bool` `false` condition and `BoolIfExists` `false` condition are not equivalent; recover the actual document before judging its protection.

The mapping describes a possible adversarial use, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DeleteUserPolicy`. IAM is a global service logged with `awsRegion: us-east-1`; review global-service event collection and retention rather than searching only a workload's Region. This audit record describes the request, not every downstream access outcome.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.userName` | Target user, which may differ from the caller. |
| `requestParameters.policyName` | Name of the deleted inline policy; does not prove MFA enforcement. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute and correlate the caller's activity. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, global IAM recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Check failures; a `null` response alone does not prove success. |

### What to Investigate

1. Confirm authorization, inspect errors, and check for immediate policy replacement.
2. Recover the previous policy and inspect its effects, actions, resources, and exact condition operators.
3. Evaluate remaining user/group permissions, boundaries, Organizations controls, and relevant resource policies.
4. Correlate with [PutUserPolicy](/events/aws-putuserpolicy/), [DeactivateMFADevice](/events/aws-deactivatemfadevice/), and subsequent activity; policy deletion does not itself remove an enrolled device or demonstrate privileged use.

### Sample Event

**Synthetic scenario.** Draco requests deletion of `MFARequired` from his user using a long-term IAM user access key. No policy document is present, so the example does not prove which credentials it restricted or that deletion granted any particular operation. No error fields are shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:35:02Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteUserPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-user-policy",
  "requestParameters": {
    "userName": "draco",
    "policyName": "MFARequired"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100000100",
  "eventID": "90000000-0000-4000-8000-000100000101",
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

- [DeleteUserPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUserPolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [MFA condition-key semantics](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-multifactorauthpresent)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
